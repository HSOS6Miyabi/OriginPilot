use crate::model::*;
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use anyhow::{anyhow, ensure, Context, Result};
use rand::{rngs::OsRng, RngCore};
use serde::Serialize;
use sqlx::{postgres::{PgPoolOptions, PgRow}, PgPool, Row};
use std::{collections::HashMap, sync::Arc, time::Duration};
#[cfg(test)] use std::time::Instant;

#[derive(Clone)]
pub struct Vault(Aes256Gcm);
impl Vault {
    pub fn new(key: &[u8]) -> Result<Self> { Ok(Self(Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("密钥长度无效"))?)) }
    pub fn seal(&self, label: &str, value: &str) -> Result<String> {
        let mut nonce = [0u8; 12]; OsRng.fill_bytes(&mut nonce);
        let ct = self.0.encrypt(Nonce::from_slice(&nonce), Payload { msg: value.as_bytes(), aad: label.as_bytes() }).map_err(|_| anyhow!("无法加密数据"))?;
        Ok(hex::encode([nonce.as_slice(), ct.as_slice()].concat()))
    }
    pub fn open(&self, label: &str, value: &str) -> Result<String> {
        let buf = hex::decode(value)?;
        ensure!(buf.len() >= 28, "加密数据格式无效");
        let pt = self.0.decrypt(Nonce::from_slice(&buf[..12]), Payload { msg: &buf[12..], aad: label.as_bytes() }).map_err(|_| anyhow!("无法解密数据，请检查数据目录中的密钥"))?;
        Ok(String::from_utf8(pt)?)
    }
    pub fn encode_credentials(&self, site: &str, creds: &Credentials) -> Result<String> { self.seal(site, &serde_json::to_string(creds)?) }
    pub fn decode_credentials(&self, site: &str, encoded: &str) -> Result<Credentials> { Ok(serde_json::from_str(&self.open(site, encoded)?)?) }
}

#[derive(Clone)]
pub struct Db {
    pub pool: PgPool,
    schedules: Arc<tokio::sync::Mutex<ScheduleState>>,
    schedule_reload: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Default)]
struct ScheduleState {
    ready: bool,
    epoch: u64,
    sites: Option<HashMap<String, Schedule>>,
    retry_at: Option<tokio::time::Instant>,
    retry_failures: u8,
}

impl ScheduleState {
    fn clear_retry(&mut self) {
        self.retry_at=None;
        self.retry_failures=0;
    }
    fn retry_pending(&self, now:tokio::time::Instant)->bool {
        self.retry_at.is_some_and(|at|at>now)
    }
    fn defer_reload(&mut self, now:tokio::time::Instant) {
        // Only failed snapshots arm this deadline; a healthy cached snapshot never does.
        let delay=Duration::from_secs((3u64 << self.retry_failures.min(3)).min(15));
        self.retry_failures=self.retry_failures.saturating_add(1);
        self.retry_at=Some(now+delay);
    }
}

#[cfg(test)]
mod schedule_retry_tests {
    use super::*;
    #[test]
    fn snapshot_retry_is_failure_only_and_capped() {
        let mut state=ScheduleState::default();
        let mut at=tokio::time::Instant::now();
        assert!(!state.retry_pending(at));
        for delay in [3,6,12,15,15] {
            state.defer_reload(at);
            assert!(state.retry_pending(at+Duration::from_secs(delay-1)));
            at+=Duration::from_secs(delay);
            assert!(!state.retry_pending(at));
        }
        state.clear_retry();
        assert!(!state.retry_pending(at));
        state.defer_reload(at);
        assert_eq!(state.retry_at,Some(at+Duration::from_secs(3)));
    }
}

#[derive(Clone, Debug, Default)]
pub struct Schedule {
    pub id: String,
    pub owner: String,
    pub owner_enabled: bool,
    pub mode: Mode,
    pub origin_mode: OriginMode,
    pub enabled: bool,
    pub interval: u64,
    pub last_cycle: i64,
    pub last_cloud_attempt: i64,
    pub pending: bool,
    pub updated_at: i64,
}
#[derive(Serialize)]
pub struct Bucket { pub origin_id: String, pub ts: i64, pub total: i64, pub passed: i64, pub eligible: i64, pub avg_ms: i64, pub min_ms: i64, pub max_ms: i64 }
#[derive(Serialize)]
pub struct Metric { pub site_id: String, pub total: i64, pub passed: i64, pub avg_ms: i64 }
#[derive(Serialize)]
pub struct FailedCheck { pub origin_id:String, pub ts:i64, pub latency:i64, pub status_code:i64, pub detail:String }
#[derive(Serialize)]
pub struct Report { pub failures:Vec<FailedCheck>, pub since: i64, pub until: i64, pub bucket_seconds: i64, pub buckets: Vec<Bucket>, pub events: Vec<Event> }

// Persisted rows are not reinterpreted or repaired by reading. A row
// with a configuration the current binary cannot decode is isolated from
// execution; valid neighbors retain their normal owner-scoped operation.
#[derive(Serialize)]
pub struct UnavailableSite { pub id:String, pub name:String, pub provider:Option<String>, pub reason:&'static str }
pub struct OwnedSiteInventory { pub sites:Vec<Site>, pub unavailable:Vec<UnavailableSite> }
fn decode_persisted(config:&str,runtime:&str)->std::result::Result<(Config,Runtime),&'static str>{
    let config:Config=serde_json::from_str(config).map_err(|_|{
        let raw=serde_json::from_str::<serde_json::Value>(config).ok();
        if raw.as_ref().and_then(|v|v.get("provider")).and_then(|v|v.as_str())
            .is_some_and(|p|serde_json::from_value::<Provider>(serde_json::Value::String(p.to_owned())).is_err()) {
            "unknown_provider"
        }else{"invalid_config"}
    })?;
    let mut rt:Runtime=serde_json::from_str(runtime).map_err(|_|"invalid_runtime")?;
    // Previous public state and transition events were committed together.
    // Restore only an existing failure incident latch, never invent a streak.
    if rt.public.as_ref().is_some_and(|p|!p.ok)&&rt.public_health.last.is_none()&&!rt.public_incident {
        let raw:serde_json::Value=serde_json::from_str(runtime).map_err(|_|"invalid_runtime")?;
        if raw.get("public_incident").is_none(){
            rt.public_incident=true;rt.last_public_failure=rt.public.clone();
        }
    }
    if config.provider==Provider::Standalone{
        let mut checked=config.clone();
        if !config.standalone_shape()||config.origins.iter().any(|o|uuid::Uuid::parse_str(&o.id).is_err())
            ||checked.validate(&Credentials::default()).is_err(){return Err("invalid_config")}
        if !rt.standalone_unbound(){return Err("invalid_runtime")}
    }
    Ok((config,rt))
}
fn schedule_skip_index(reason:&str)->usize{
    match reason{"unknown_provider"=>0,"invalid_config"=>1,"invalid_runtime"=>2,_=>3}
}
#[cfg(test)]
#[test]
fn schedule_skip_counts_fixed_categories(){
    let mut counts=[0u64;4];
    for reason in ["unknown_provider","invalid_config","invalid_runtime","invalid_config","other"]{counts[schedule_skip_index(reason)]+=1;}
    assert_eq!(counts,[1,2,1,1]);
}
fn unavailable_site(id:String,config:&str,reason:&'static str)->UnavailableSite{
    let raw=serde_json::from_str::<serde_json::Value>(config).ok();
    let name=raw.as_ref().and_then(|v|v.get("name")).and_then(|v|v.as_str())
        .map(|s|s.chars().filter(|c|!c.is_control()).take(100).collect::<String>())
        .filter(|s|!s.trim().is_empty()).unwrap_or_else(||id.clone());
    let provider=raw.as_ref().and_then(|v|v.get("provider")).and_then(|v|v.as_str())
        .filter(|p|!p.is_empty()&&p.len()<=64&&p.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'))
        .map(str::to_owned);
    UnavailableSite{id,name,provider,reason}
}
fn decode_site(row: &PgRow) -> Result<(Site, String)> {
    let (config,runtime)=decode_persisted(row.try_get("config")?,row.try_get("runtime")?)
        .map_err(|reason|anyhow!("站点已隔离，原配置保留: {reason}"))?;
    let secret: String = row.try_get("secret")?;
    let has_credentials=config.provider!=Provider::Standalone&&!secret.is_empty();
    Ok((Site { id: row.try_get("id")?, config, runtime, has_credentials }, secret))
}
fn event_row(r: &PgRow) -> Result<Event> {
    Ok(Event { id: r.try_get("id")?, site_id: r.try_get("site_id")?, ts: r.try_get("ts")?, kind: r.try_get("kind")?, message: r.try_get("message")?, from_origin: r.try_get("from_origin")?, to_origin: r.try_get("to_origin")?, request_id: r.try_get("request_id")? })
}
// Never log SQLx Display/Debug text at a database boundary. Driver or server
// details can contain connection parameters or values. Keep fixed categories
// and a syntactically constrained SQLSTATE for diagnosis.
fn safe_sqlstate(code:Option<&str>)->Option<String>{
    code.filter(|s|s.len()==5&&s.bytes().all(|b|b.is_ascii_digit()||b.is_ascii_uppercase())).map(str::to_owned)
}
pub fn database_log_fields(error:&sqlx::Error)->(&'static str,Option<String>){
    if let Some(db)=error.as_database_error(){
        let code=db.code();
        ("database",safe_sqlstate(code.as_deref()))
    }else{("connection_or_driver",None)}
}
pub fn database_anyhow_log_fields(error:&anyhow::Error)->(&'static str,Option<String>){
    error.downcast_ref::<sqlx::Error>().map(database_log_fields).unwrap_or(("database_operation",None))
}
#[cfg(test)]
#[test]
fn database_log_code_never_accepts_unstructured_detail(){
    assert_eq!(safe_sqlstate(Some("28P01")).as_deref(),Some("28P01"));
    assert_eq!(safe_sqlstate(Some("3D000")).as_deref(),Some("3D000"));
    assert_eq!(safe_sqlstate(Some("postgres://fixture:FAKE_SENTINEL@localhost/db")),None);
    assert_eq!(safe_sqlstate(Some("28P01 FAKE_SENTINEL")),None);
    assert_eq!(safe_sqlstate(Some("a0000")),None);
    assert_eq!(safe_sqlstate(None),None);
}
pub fn require_postgres_url(url:&str)->Result<()> {
    ensure!(url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "数据库连接地址必须使用 postgres: 或 postgresql:，并预装 TimescaleDB");
    Ok(())
}
fn prune_reclaim_sql(checks:u64,events:u64)->Option<&'static str>{
    match (checks>0,events>0){
        (true,true)=>Some("VACUUM (ANALYZE, SKIP_LOCKED) op_checks, op_events"),
        (true,false)=>Some("VACUUM (ANALYZE, SKIP_LOCKED) op_checks"),
        (false,true)=>Some("VACUUM (ANALYZE, SKIP_LOCKED) op_events"),
        (false,false)=>None,
    }
}
#[cfg(test)]
#[test]
fn prune_reclaim_only_after_deleted_rows(){
    assert_eq!(prune_reclaim_sql(0,0),None);
    assert_eq!(prune_reclaim_sql(1,0),Some("VACUUM (ANALYZE, SKIP_LOCKED) op_checks"));
    assert_eq!(prune_reclaim_sql(0,1),Some("VACUUM (ANALYZE, SKIP_LOCKED) op_events"));
    assert_eq!(prune_reclaim_sql(1,1),Some("VACUUM (ANALYZE, SKIP_LOCKED) op_checks, op_events"));
}
const SCHEMA_VERSION:i64=11;

// PostgreSQL remains the connection protocol, but probe storage is TimescaleDB
// only. Existing populated tables are converted explicitly by the operator.
async fn timescale_before_migrate(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<bool> {
    let installed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname='timescaledb')",
    ).fetch_one(&mut **tx).await?;
    ensure!(installed, "OriginPilot requires the TimescaleDB extension in this database");
    let public_schema: bool = sqlx::query_scalar("SELECT current_schema()='public'")
        .fetch_one(&mut **tx).await?;
    ensure!(public_schema, "OriginPilot TimescaleDB requires public as the current schema");
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('public.op_checks') IS NOT NULL")
        .fetch_one(&mut **tx).await?;
    if exists {
        timescale_check_dimension(tx).await?;
    }
    Ok(!exists)
}

async fn timescale_check_dimension(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<()> {
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM timescaledb_information.dimensions
         WHERE hypertable_schema='public' AND hypertable_name='op_checks'
           AND dimension_number=1 AND column_name='ts' AND integer_interval>0)",
    ).fetch_one(&mut **tx).await?;
    ensure!(valid, "public.op_checks must be a TimescaleDB hypertable; stop all writers and run ops/postgres/timescale-op-checks.sql");
    Ok(())
}

async fn migrate(pool:&PgPool)->Result<()> {
    let mut tx=pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(418027310214)").execute(&mut *tx).await?;
    let fresh_timescale = timescale_before_migrate(&mut tx).await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS op_schema_version (id BIGINT PRIMARY KEY CHECK (id=1), version BIGINT NOT NULL)").execute(&mut *tx).await?;
    sqlx::query("INSERT INTO op_schema_version(id,version) VALUES(1,0) ON CONFLICT(id) DO NOTHING").execute(&mut *tx).await?;
    let version:i64=sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(&mut *tx).await?;
    ensure!((0..=SCHEMA_VERSION).contains(&version),"数据库结构版本高于当前程序支持的版本");
    ensure!(!fresh_timescale || version==0,"OriginPilot schema is missing public.op_checks");
    for (number,source) in [(1,include_str!("schema.sql")),(2,include_str!("migrations/002_report_index.sql")),(3,include_str!("migrations/003_notifications.sql")),(4,include_str!("migrations/004_public_metrics_index.sql")),(5,include_str!("migrations/005_public_metrics_covering_index.sql")),(6,include_str!("migrations/006_site_owners.sql"))] {
        if version<number {
            // Each migration consists of standalone DDL/DML statements.
            for statement in source.split(';').map(str::trim).filter(|s|!s.is_empty()) {
                sqlx::query(statement).execute(&mut *tx).await?;
            }
        }
    }
    if version<7{
        let rows=sqlx::query("SELECT s.id,s.config,o.username FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id WHERE s.resource_key LIKE 'cloudflare:%' OR s.resource_key LIKE 'user:%:cloudflare:%'").fetch_all(&mut *tx).await?;
        for row in rows{
            let cfg:Config=serde_json::from_str(&row.try_get::<String,_>("config")?)?;
            if cfg.provider!=crate::model::Provider::CloudflareDns{continue;}
            let owner:String=row.try_get("username")?;
            let key=cfg.resource_key();
            let key=if owner=="admin"||matches!(cfg.mode,Mode::Automatic|Mode::Ddns){key}else{format!("user:{owner}:{key}")};
            sqlx::query("UPDATE op_sites SET resource_key=$1 WHERE id=$2").bind(key).bind(row.try_get::<String,_>("id")?).execute(&mut *tx).await?;
        }
    }
    if fresh_timescale {
        sqlx::query(
            "SELECT create_hypertable('public.op_checks'::regclass, by_range('ts',86400::bigint),
             create_default_indexes=>FALSE, migrate_data=>FALSE)::text",
        ).execute(&mut *tx).await.context("creating the empty OriginPilot probe hypertable failed")?;
        timescale_check_dimension(&mut tx).await?;
    }
    if version<8 {
        for statement in include_str!("migrations/008_auth_pg.sql").split("-- op:statement").map(str::trim).filter(|s|!s.is_empty()) {
            sqlx::query(statement).execute(&mut *tx).await?;
        }
    }
    if version<9 {
        for statement in include_str!("migrations/009_dashboard_updates.sql").split("-- op:statement").map(str::trim).filter(|s|!s.is_empty()) {
            sqlx::query(statement).execute(&mut *tx).await?;
        }
    }
    if version<10 {
        for statement in include_str!("migrations/010_origin_alert_state.sql").split(';').map(str::trim).filter(|s|!s.is_empty()) {
            sqlx::query(statement).execute(&mut *tx).await?;
        }
    }
    if version<11 {
        for statement in include_str!("migrations/011_origin_alert_evidence.sql").split(';').map(str::trim).filter(|s|!s.is_empty()) {
            sqlx::query(statement).execute(&mut *tx).await?;
        }
    }
    sqlx::query("UPDATE op_schema_version SET version=$1 WHERE id=1").bind(SCHEMA_VERSION).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
pub(crate) fn placeholders(rows: usize, columns: usize) -> String {
    use std::fmt::Write;
    let mut sql = String::with_capacity(rows * (columns * 5 + 2));
    for row in 0..rows {
        if row > 0 { sql.push(','); }
        sql.push('(');
        for col in 1..=columns {
            if col > 1 { sql.push(','); }
            write!(sql, "${}", row * columns + col).unwrap();
        }
        sql.push(')');
    }
    sql
}

impl Db {
    pub async fn connect(url:&str)->Result<Self> {
        require_postgres_url(url)?;
        let pool = match PgPoolOptions::new().max_connections(8).acquire_timeout(Duration::from_secs(10)).connect(url).await {
            Ok(pool) => pool,
            Err(e) if e.as_database_error().and_then(|d| d.code()).as_deref()==Some("3D000") =>
                return Err(anyhow!("OriginPilot requires an existing database: provision the database and install TimescaleDB before connecting")),
            Err(_) => return Err(anyhow!("无法连接数据库；请检查受保护的连接配置")),
        };
        let extension:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname='timescaledb')").fetch_one(&pool).await?;
        ensure!(extension,"OriginPilot requires the TimescaleDB extension in this database");
        let has_legacy_schema:bool=sqlx::query_scalar(
            "SELECT to_regclass('public.op_schema_version') IS NOT NULL")
            .fetch_one(&pool).await?;
        let has_auth_schema:bool=sqlx::query_scalar(
            "SELECT to_regclass('public.op_auth_admin') IS NOT NULL")
            .fetch_one(&pool).await?;
        if has_legacy_schema && !has_auth_schema {
            anyhow::bail!("既有 OriginPilot 数据库尚未导入安装状态；请先执行离线迁移，不可直接启动");
        }
        migrate(&pool).await.context("无法升级数据库结构")?;
        Ok(Self { pool, schedules: Arc::default(), schedule_reload: Arc::default() })
    }
    pub async fn reset_runtime(&self)->Result<()> {
        let mut tx=self.pool.begin().await?;
        let rows=sqlx::query("SELECT id,config,runtime FROM op_sites").fetch_all(&mut *tx).await?;
        for row in rows {
            let id:String=row.try_get("id")?;
            let Ok((_,mut rt))=decode_persisted(row.try_get("config")?,row.try_get("runtime")?) else{continue};
            let previous=(rt.public.take(),std::mem::take(&mut rt.public_health),rt.public_incident,rt.last_public_failure.take());
            rt.reset_observations();
            (rt.public,rt.public_health,rt.public_incident,rt.last_public_failure)=previous;
            sqlx::query("UPDATE op_sites SET runtime=$1 WHERE id=$2").bind(serde_json::to_string(&rt)?).bind(id).execute(&mut *tx).await?;
        }
        Self::notify_schedules(&mut tx).await?;
        tx.commit().await?;
        self.invalidate_schedules().await;
        Ok(())
    }
    #[cfg(test)]
    pub async fn list(&self) -> Result<Vec<Site>> {
        let rows = sqlx::query("SELECT id,config,CASE WHEN config IS JSON OBJECT THEN CASE WHEN config::jsonb->>'provider'='standalone' THEN '' ELSE secret END ELSE '' END AS secret,runtime FROM op_sites ORDER BY updated_at DESC,id").fetch_all(&self.pool).await?;
        rows.iter().map(|r| decode_site(r).map(|(s,_)| s)).collect()
    }

    pub async fn notify_schedules(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>)->Result<()> {
        sqlx::query("SELECT pg_notify('originpilot_schedule_change','')").execute(&mut **tx).await?;
        Ok(())
    }

    pub async fn invalidate_schedules(&self) {
        let mut state=self.schedules.lock().await;
        state.epoch=state.epoch.wrapping_add(1);
        state.sites=None;
        state.clear_retry();
    }

    async fn schedule_listener_state(&self,ready:bool) {
        let mut state=self.schedules.lock().await;
        state.ready=ready;
        state.epoch=state.epoch.wrapping_add(1);
        state.sites=None;
        state.clear_retry();
    }

    pub async fn listen_schedules(&self) {
        let options=(*self.pool.connect_options()).clone().application_name("originpilot-schedule-listener");
        let pool=PgPoolOptions::new().max_connections(1).acquire_timeout(Duration::from_secs(5)).connect_lazy_with(options);
        let mut delay=Duration::from_millis(250);
        loop{
            let result=async {
                let mut l=sqlx::postgres::PgListener::connect_with(&pool).await?;
                l.listen("originpilot_schedule_change").await?;
                delay=Duration::from_millis(250);
                self.schedule_listener_state(true).await;
                while l.try_recv().await?.is_some(){self.invalidate_schedules().await;}
                Ok::<(),sqlx::Error>(())
            }.await;
            self.schedule_listener_state(false).await;
            if let Err(error)=result{let(category,sqlstate)=database_log_fields(&error);tracing::warn!(category,sqlstate=?sqlstate,"schedule change listener interrupted");}
            tokio::time::sleep(delay).await;
            delay=(delay*2).min(Duration::from_secs(15));
        }
    }

    pub async fn schedules(&self) -> Result<Option<Vec<Schedule>>> {
        {
            let state=self.schedules.lock().await;
            if !state.ready{return Ok(None);}
            if let Some(s)=state.sites.as_ref(){return Ok(Some(s.values().cloned().collect()));}
        }
        let _reload=self.schedule_reload.lock().await;
        for _ in 0..3 {
            let epoch={
                let state=self.schedules.lock().await;
                if !state.ready||state.retry_pending(tokio::time::Instant::now()){return Ok(None);}
                if let Some(s)=state.sites.as_ref(){return Ok(Some(s.values().cloned().collect()));}
                state.epoch
            };
            // Decode each cached configuration once at snapshot reload. A
            // corrupt/unknown row is not a database-wide scheduler failure.
            // One PostgreSQL MVCC snapshot reads site configuration, runtime, owner and authorization.
            let mut skipped=[0u64;4];
            let result:Result<HashMap<String,Schedule>>=async{
            let rows=sqlx::query("SELECT s.id,s.updated_at,s.config,s.runtime,o.username,
                COALESCE(a.enabled,false) OR o.username='admin' AS owner_enabled
                FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id
                LEFT JOIN op_auth_accounts a ON a.username=o.username").fetch_all(&self.pool).await?;
            let mut sites=HashMap::with_capacity(rows.len());
            for r in rows {
                let id:String=r.try_get("id")?;
                let (cfg,rt)=match decode_persisted(r.try_get("config")?,r.try_get("runtime")?){
                    Ok(value)=>value,
                    Err(reason)=>{let count=&mut skipped[schedule_skip_index(reason)];*count=count.saturating_add(1);continue;}
                };
                sites.insert(id.clone(),Schedule {
                    id,owner:r.try_get("username")?,owner_enabled:r.try_get("owner_enabled")?,
                    updated_at:r.try_get("updated_at")?,enabled:cfg.enabled,interval:cfg.interval,mode:cfg.mode,origin_mode:cfg.origin_mode,
                    last_cycle:rt.last_cycle,last_cloud_attempt:rt.last_cloud_attempt,pending:rt.pending.is_some(),
                });
            }
            Ok(sites)
            }.await;
            let mut state=self.schedules.lock().await;
            if !state.ready{return Ok(None);}
            if state.epoch!=epoch{continue;}
            let sites=match result{
                Ok(sites)=>sites,
                Err(error)=>{
                    state.defer_reload(tokio::time::Instant::now());
                    return Err(error);
                }
            };
            state.clear_retry();
            let results=sites.values().cloned().collect();
            let decoded_sites=sites.len();
            state.sites=Some(sites);
            if skipped.iter().any(|&n|n>0){
                tracing::warn!(decoded_sites,unknown_provider=skipped[0],invalid_config=skipped[1],invalid_runtime=skipped[2],other=skipped[3],"scheduler skipped unavailable site records");
            }
            return Ok(Some(results));
        }
        // Active mutations prevented a consistent publish; don't launch from an older snapshot.
        Ok(None)
    }
    pub async fn get(&self, id: &str) -> Result<Option<(Site,String)>> {
        sqlx::query("SELECT id,config,CASE WHEN config IS JSON OBJECT THEN CASE WHEN config::jsonb->>'provider'='standalone' THEN '' ELSE secret END ELSE '' END AS secret,runtime FROM op_sites WHERE id=$1").bind(id).fetch_optional(&self.pool).await?.as_ref().map(decode_site).transpose()
    }
    pub async fn inventory_owned(&self, username:&str) -> Result<OwnedSiteInventory> {
        // Only the owner's rows, and only the presence of credentials, not
        // their sealed bytes, is needed to render the inventory.
        let rows=sqlx::query("SELECT s.id,s.config,(s.secret<>'') AS has_credentials,s.runtime FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id WHERE o.username=$1 ORDER BY s.updated_at DESC,s.id").bind(username).fetch_all(&self.pool).await?;
        let mut inventory=OwnedSiteInventory{sites:Vec::with_capacity(rows.len()),unavailable:Vec::new()};
        for row in &rows {
            let id:String=row.try_get("id")?;
            let raw:&str=row.try_get("config")?;
            match decode_persisted(raw,row.try_get("runtime")?) {
                Ok((config,runtime))=>inventory.sites.push(Site{id,has_credentials:config.provider!=Provider::Standalone&&row.try_get("has_credentials")?,config,runtime}),
                Err(reason)=>inventory.unavailable.push(unavailable_site(id,raw,reason)),
            }
        }
        Ok(inventory)
    }
    #[cfg(test)]
    pub async fn list_owned(&self,username:&str)->Result<Vec<Site>>{Ok(self.inventory_owned(username).await?.sites)}
    pub async fn owner(&self,id:&str)->Result<Option<String>> {
        Ok(sqlx::query_scalar("SELECT username FROM op_site_owners WHERE site_id=$1").bind(id).fetch_optional(&self.pool).await?)
    }
    pub async fn count_owned(&self,username:&str)->Result<i64>{
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM op_site_owners WHERE username=$1").bind(username).fetch_one(&self.pool).await?)
    }
    pub async fn account_site_counts(&self)->Result<HashMap<String,i64>>{
        let rows=sqlx::query("SELECT username,COUNT(*) AS total FROM op_site_owners GROUP BY username").fetch_all(&self.pool).await?;
        rows.iter().map(|r|Ok((r.try_get("username")?,r.try_get("total")?))).collect()
    }
    pub async fn reset_owned_runtime(&self,username:&str)->Result<()>{
        let mut tx=self.pool.begin().await?;
        let rows=sqlx::query("SELECT s.id,s.config,s.runtime FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id WHERE o.username=$1").bind(username).fetch_all(&mut *tx).await?;
        for row in rows{
            let id:String=row.try_get("id")?;
            let Ok((cfg,mut rt))=decode_persisted(row.try_get("config")?,row.try_get("runtime")?) else{continue};
            rt.reset_observations();
            if !cfg.enabled&&rt.pending.is_none(){rt.status="paused".into();}
            sqlx::query("UPDATE op_sites SET runtime=$1,updated_at=$2 WHERE id=$3").bind(serde_json::to_string(&rt)?).bind(now()).bind(id).execute(&mut *tx).await?;
        }
        Self::notify_schedules(&mut tx).await?;
        tx.commit().await?;
        self.invalidate_schedules().await;
        Ok(())
    }
    pub async fn delete_owned(&self,username:&str)->Result<u64>{
        let mut tx=self.pool.begin().await?;
        for statement in [
            "DELETE FROM op_checks WHERE site_id IN (SELECT site_id FROM op_site_owners WHERE username=$1)",
            "DELETE FROM op_events WHERE site_id IN (SELECT site_id FROM op_site_owners WHERE username=$1)",
        ]{
            sqlx::query(statement).bind(username).execute(&mut *tx).await?;
        }
        let deleted=sqlx::query("DELETE FROM op_sites WHERE id IN (SELECT site_id FROM op_site_owners WHERE username=$1)").bind(username).execute(&mut *tx).await?.rows_affected();
        sqlx::query("DELETE FROM op_site_owners WHERE username=$1").bind(username).execute(&mut *tx).await?;
        Self::notify_schedules(&mut tx).await?;
        tx.commit().await?;
        self.invalidate_schedules().await;
        Ok(deleted)
    }
    pub async fn get_owned(&self,id:&str,username:&str)->Result<Option<(Site,String)>> {
        sqlx::query("SELECT s.id,s.config,CASE WHEN s.config IS JSON OBJECT THEN CASE WHEN s.config::jsonb->>'provider'='standalone' THEN '' ELSE s.secret END ELSE '' END AS secret,s.runtime FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id WHERE s.id=$1 AND o.username=$2").bind(id).bind(username).fetch_optional(&self.pool).await?.as_ref().map(decode_site).transpose()
    }
    fn resource_key(site:&Site,username:&str)->String {
        let key=site.config.resource_key();
        if username=="admin" || matches!(site.config.mode,Mode::Automatic|Mode::Ddns) {key} else {format!("user:{username}:{key}")}
    }
    pub async fn ensure_dns_can_provision(&self,site_id:&str,config:&Config)->Result<()> {
        let Some(scope)=config.dns_write_scope() else{return Ok(())};
        let rows=sqlx::query("SELECT config,runtime FROM op_sites WHERE id<>$1").bind(site_id).fetch_all(&self.pool).await?;
        for row in rows {
            let raw:String=row.try_get("config")?;
            let other:Config=serde_json::from_str(&raw)?;
            if other.provider==Provider::Standalone{
                ensure!(decode_persisted(&raw,&row.try_get::<String,_>("runtime")?).is_ok(),"无法确认旧独立监测配置，保留原 DNS 保护");
            }
            ensure!(other.dns_write_scope().as_deref()!=Some(scope.as_str()),
                "Cannot create a missing DNS record while another writer is configured for this zone/name/type");
        }
        Ok(())
    }
    async fn guard_dns_write_scope(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,site:&Site)->Result<()> {
        let Some(scope)=site.config.dns_write_scope() else{return Ok(())};
        // Serialize configuration claims without replacing legacy explicit
        // record IDs. This lock is only for saving site configurations, not polling.
        sqlx::query("UPDATE op_schema_version SET version=version WHERE id=1").execute(&mut **tx).await?;
        let rows=sqlx::query("SELECT config,runtime FROM op_sites WHERE id<>$1").bind(&site.id).fetch_all(&mut **tx).await?;
        for row in rows {
            let raw:String=row.try_get("config")?;
            let other:Config=serde_json::from_str(&raw)?;
            if other.provider==Provider::Standalone{
                ensure!(decode_persisted(&raw,&row.try_get::<String,_>("runtime")?).is_ok(),"无法确认旧独立监测配置，保留原 DNS 保护");
            }
            if other.dns_write_scope().as_deref()==Some(scope.as_str()) {
                let rt:Runtime=serde_json::from_str(&row.try_get::<String,_>("runtime")?)?;
                let candidate=[Some(&site.config.record_id),site.runtime.dns_record_id.as_ref(),site.runtime.pending_dns_record_id.as_ref()];
                let occupied=[Some(&other.record_id),rt.dns_record_id.as_ref(),rt.pending_dns_record_id.as_ref()];
                let shares_id=candidate.into_iter().flatten().filter(|id|!id.is_empty())
                    .any(|id|occupied.into_iter().flatten().any(|existing|existing==id));
                ensure!(site.config.permits_dns_overlap(&other)&&!shares_id,
                    "This DNS zone/name/type already has a writer; only distinct, explicitly selected record IDs may coexist");
            }
        }
        Ok(())
    }
    #[cfg(test)]
    pub async fn create(&self,site:&Site,secret:&str)->Result<()> {
        self.create_owned(site,secret,"admin").await
    }
    pub async fn create_owned(&self, site: &Site, secret: &str, username:&str) -> Result<()> {
        if site.config.provider==Provider::Standalone{ensure!(secret.is_empty()&&site.config.standalone_shape()&&site.runtime.standalone_unbound(),"独立监测不接受云绑定或凭据");}
        let mut tx=self.pool.begin().await?;
        Self::guard_dns_write_scope(&mut tx,site).await?;
        sqlx::query("INSERT INTO op_sites(id,resource_key,config,secret,runtime,updated_at) VALUES($1,$2,$3,$4,$5,$6)")
            .bind(&site.id).bind(Self::resource_key(site,username)).bind(serde_json::to_string(&site.config)?).bind(secret).bind(serde_json::to_string(&site.runtime)?).bind(now()).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO op_site_owners(site_id,username) VALUES($1,$2)").bind(&site.id).bind(username).execute(&mut *tx).await?;
        tx=reconcile_origin_alert_incarnations(tx,&site.id,None,&site.config).await?;
        Self::notify_schedules(&mut tx).await?;
        tx.commit().await?;
        self.invalidate_schedules().await;
        Ok(())
    }
    pub async fn toggle_standalone(&self,site:&Site)->Result<()>{
        ensure!(site.config.standalone_shape()&&site.runtime.standalone_unbound(),"独立监测配置或运行状态无效");
        let mut tx=self.pool.begin().await?;
        let changed=sqlx::query("UPDATE op_sites SET config=jsonb_set(config::jsonb,'{enabled}',to_jsonb($1::boolean),false)::text,runtime=$2,updated_at=$3 WHERE id=$4 AND config::jsonb->>'provider'='standalone' AND config::jsonb->>'domain'=$5")
            .bind(site.config.enabled).bind(serde_json::to_string(&site.runtime)?).bind(now()).bind(&site.id).bind(&site.config.domain)
            .execute(&mut *tx).await?.rows_affected();
        ensure!(changed==1,"独立监测身份已变化");
        Self::notify_schedules(&mut tx).await?;
        tx.commit().await?;
        self.invalidate_schedules().await;
        Ok(())
    }
    pub async fn update_standalone(&self,site:&Site)->Result<()>{
        ensure!(site.config.standalone_shape()&&site.runtime.standalone_unbound(),"独立监测配置或运行状态无效");
        let mut tx=self.pool.begin().await?;
        // A typed edit must not silently erase unknown historical extension keys.
        // A normal pause/enable uses the separate field-only path above.
        let previous:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1 FOR UPDATE").bind(&site.id).fetch_one(&mut *tx).await?;
        let raw:serde_json::Value=serde_json::from_str(&previous)?;
        let typed:Config=serde_json::from_value(raw.clone())?;
        fn known_keys(raw:&serde_json::Value,typed:&serde_json::Value)->bool{
            match (raw,typed){
                (serde_json::Value::Object(r),serde_json::Value::Object(t))=>r.iter().all(|(k,v)|t.get(k).is_some_and(|other|known_keys(v,other))),
                (serde_json::Value::Array(r),serde_json::Value::Array(t))=>r.len()==t.len()&&r.iter().zip(t).all(|(v,o)|known_keys(v,o)),
                _=>true,
            }
        }
        ensure!(known_keys(&raw,&serde_json::to_value(&typed)?),"旧配置包含未识别扩展字段，保留原配置；可继续监测或暂停");
        let changed=sqlx::query("UPDATE op_sites SET config=$1,runtime=$2,updated_at=$3 WHERE id=$4 AND config::jsonb->>'provider'='standalone' AND config::jsonb->>'domain'=$5")
            .bind(serde_json::to_string(&site.config)?).bind(serde_json::to_string(&site.runtime)?).bind(now()).bind(&site.id).bind(&site.config.domain)
            .execute(&mut *tx).await?.rows_affected();
        ensure!(changed==1,"独立监测身份已变化，不能自动替换原站点");
        tx=reconcile_origin_alert_incarnations(tx,&site.id,Some(&typed),&site.config).await?;
        Self::notify_schedules(&mut tx).await?;
        tx.commit().await?;
        self.invalidate_schedules().await;
        Ok(())
    }
    pub async fn update(&self, site: &Site, secret: &str) -> Result<()> {
        ensure!(site.config.provider!=Provider::Standalone,"独立监测须使用无云凭据更新路径");
        let owner=self.owner(&site.id).await?.ok_or_else(||anyhow!("站点不存在"))?;
        let mut tx=self.pool.begin().await?;
        Self::guard_dns_write_scope(&mut tx,site).await?;
        let previous:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(&site.id).fetch_one(&mut *tx).await?;
        // Old ordinary update may replace an unreadable former config.
        let previous:Option<Config>=serde_json::from_str(&previous).ok();
        sqlx::query("UPDATE op_sites SET resource_key=$1,config=$2,secret=$3,runtime=$4,updated_at=$5 WHERE id=$6")
            .bind(Self::resource_key(site,&owner)).bind(serde_json::to_string(&site.config)?).bind(secret).bind(serde_json::to_string(&site.runtime)?).bind(now()).bind(&site.id).execute(&mut *tx).await?;
        tx=reconcile_origin_alert_incarnations(tx,&site.id,previous.as_ref(),&site.config).await?;
        Self::notify_schedules(&mut tx).await?;
        tx.commit().await?;
        self.invalidate_schedules().await;
        Ok(())
    }
    pub async fn delete(&self, site: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        // Explicit deletion also works if a SQLite connection was re-established.
        sqlx::query("DELETE FROM op_checks WHERE site_id=$1").bind(site).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM op_events WHERE site_id=$1").bind(site).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM op_site_owners WHERE site_id=$1").bind(site).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM op_sites WHERE id=$1").bind(site).execute(&mut *tx).await?;
        Self::notify_schedules(&mut tx).await?;
        tx.commit().await?;
        self.invalidate_schedules().await;
        Ok(())
    }
    pub async fn commit(&self, site: &str, rt: &Runtime, samples: &[(String,Sample)], events: &[Event]) -> Result<()> {
        let mut tx=self.pool.begin().await?;
        // Keep the existing checks-before-parent-lock order.
        insert_monitor_samples(&mut tx,site,samples).await?;
        write_monitor_runtime(&mut tx,site,rt).await?;
        insert_monitor_events(&mut tx,events).await?;
        if !events.is_empty(){crate::notifications::enqueue(&mut tx,site,events).await?;}
        tx.commit().await?;
        self.record_committed_schedule(site,rt).await;
        Ok(())
    }
    async fn record_committed_schedule(&self,site:&str,rt:&Runtime){
        let mut schedule=self.schedules.lock().await;
        // A successful probe commit is reflected in-memory but sends no database notification.
        schedule.epoch=schedule.epoch.wrapping_add(1);
        if let Some(entry)=schedule.sites.as_mut().and_then(|sites|sites.get_mut(site)){
            entry.last_cycle=rt.last_cycle;
            entry.last_cloud_attempt=rt.last_cloud_attempt;
            entry.pending=rt.pending.is_some();
        }
    }
    #[cfg(test)]
    pub async fn metrics_owned(&self, username:&str) -> Result<Vec<Metric>> { self.metrics_owned_since(username,now()-86400).await }
    pub async fn metrics_owned_since(&self,username:&str,since:i64)->Result<Vec<Metric>> {
        let rows=sqlx::query("SELECT c.site_id,COUNT(*) AS total,CAST(SUM(c.ok) AS BIGINT) AS passed,CAST(AVG(c.latency) AS BIGINT) AS avg_ms FROM op_site_owners o JOIN op_checks c ON c.site_id=o.site_id WHERE o.username=$1 AND c.origin_id='@public' AND c.ts >= $2 GROUP BY c.site_id").bind(username).bind(since).fetch_all(&self.pool).await?;
        rows.iter().map(|r|Ok(Metric{site_id:r.try_get("site_id")?,total:r.try_get("total")?,passed:r.try_get("passed")?,avg_ms:r.try_get("avg_ms")?})).collect()
    }
    pub async fn events_owned(&self,username:&str,since:i64,limit:i64)->Result<Vec<Event>> {
        let rows=sqlx::query("SELECT e.id,e.site_id,e.ts,e.kind,e.message,e.from_origin,e.to_origin,e.request_id FROM op_events e JOIN op_site_owners o ON o.site_id=e.site_id WHERE o.username=$1 AND e.ts >= $2 ORDER BY e.ts DESC,e.id LIMIT $3").bind(username).bind(since).bind(limit).fetch_all(&self.pool).await?;
        rows.iter().map(event_row).collect()
    }
    #[cfg(test)]
    pub async fn metrics(&self) -> Result<Vec<Metric>> {
        let rows = sqlx::query("SELECT site_id,COUNT(*) AS total,CAST(SUM(ok) AS BIGINT) AS passed,CAST(AVG(latency) AS BIGINT) AS avg_ms FROM op_checks WHERE origin_id='@public' AND ts >= $1 GROUP BY site_id").bind(now()-86400).fetch_all(&self.pool).await?;
        rows.iter().map(|r| Ok(Metric { site_id:r.try_get("site_id")?, total:r.try_get("total")?, passed:r.try_get("passed")?, avg_ms:r.try_get("avg_ms")? })).collect()
    }
    #[cfg(test)]
    pub async fn events(&self, site: Option<&str>, since: i64, limit: i64) -> Result<Vec<Event>> {
        let rows = if let Some(site) = site {
            sqlx::query("SELECT id,site_id,ts,kind,message,from_origin,to_origin,request_id FROM op_events WHERE site_id=$1 AND ts >= $2 ORDER BY ts DESC,id LIMIT $3").bind(site).bind(since).bind(limit).fetch_all(&self.pool).await?
        } else {
            sqlx::query("SELECT id,site_id,ts,kind,message,from_origin,to_origin,request_id FROM op_events WHERE ts >= $1 ORDER BY ts DESC,id LIMIT $2").bind(since).bind(limit).fetch_all(&self.pool).await?
        };
        rows.iter().map(event_row).collect()
    }
    #[cfg(test)]
    pub async fn report(&self, site: &str, hours: i64) -> Result<Report> {
        let latest=now();
        self.report_between(site,latest-hours*3600,latest+1).await
    }
    pub async fn report_between(&self, site:&str, since:i64, exclusive_until:i64) -> Result<Report> {
        self.report_between_with_bucket(site,since,exclusive_until,None).await
    }
    pub(crate) async fn report_between_with_bucket(&self, site:&str, since:i64, exclusive_until:i64, explicit:Option<i64>) -> Result<Report> {
        let bucket_seconds=if let Some(bucket)=explicit{
            ensure!(crate::history::explicit_report_bucket_allowed(since,exclusive_until,bucket),"invalid explicit report bucket");
            bucket
        }else{((exclusive_until-since-1)/120).max(30)};
        let until=exclusive_until-1;
        const MAX_EXPLICIT_REPORT_ROWS:i64=60000;
        let sql="SELECT origin_id, CAST(ts / $1 AS BIGINT)*$1 AS bucket, COUNT(*) AS total, CAST(SUM(ok) AS BIGINT) AS passed, CAST(SUM(eligible) AS BIGINT) AS eligible, CAST(AVG(latency) AS BIGINT) AS avg_ms, MIN(latency) AS min_ms, MAX(latency) AS max_ms FROM op_checks WHERE site_id=$2 AND ts >= $3 AND ts <= $4 GROUP BY origin_id,bucket ORDER BY bucket,origin_id";
        let rows=if explicit.is_some(){
            // Fetch one extra grouped row to distinguish a complete result
            // from an over-budget result. Never return a truncated report.
            let limited_sql=format!("{sql} LIMIT $5");
            let rows=sqlx::query(&limited_sql)
                .bind(bucket_seconds).bind(site).bind(since).bind(until).bind(MAX_EXPLICIT_REPORT_ROWS+1)
                .fetch_all(&self.pool).await?;
            ensure!(rows.len()<=MAX_EXPLICIT_REPORT_ROWS as usize,"历史记录超过每站 60000 个采样结果，请手动缩短时段或调整粒度；不会自动降低粒度。");
            rows
        }else{
            sqlx::query(sql).bind(bucket_seconds).bind(site).bind(since).bind(until).fetch_all(&self.pool).await?
        };
        let buckets: Result<Vec<_>> = rows.iter().map(|r| Ok(Bucket { origin_id:r.try_get("origin_id")?, ts:r.try_get("bucket")?, total:r.try_get("total")?, passed:r.try_get("passed")?, eligible:r.try_get("eligible")?, avg_ms:r.try_get("avg_ms")?, min_ms:r.try_get("min_ms")?, max_ms:r.try_get("max_ms")? })).collect();
        let events: Result<Vec<_>> = sqlx::query("SELECT id,site_id,ts,kind,message,from_origin,to_origin,request_id FROM op_events WHERE site_id=$1 AND ts >= $2 AND ts <= $3 ORDER BY ts DESC,id LIMIT 200")
            .bind(site).bind(since).bind(until).fetch_all(&self.pool).await?
            .iter().map(event_row).collect();
        // A valid single-homepage monitor has two display mirrors of one
        // physical observation when public monitoring is enabled. Filter the
        // selected history stream before LIMIT, without touching stored rows.
        // Unknown/malformed legacy rows retain the original report semantics.
        let persisted=sqlx::query("SELECT config,runtime FROM op_sites WHERE id=$1")
            .bind(site).fetch_optional(&self.pool).await?;
        let selected=persisted.as_ref().and_then(|r|{
            let (cfg,_)=decode_persisted(r.try_get::<String,_>("config").ok()?.as_str(),r.try_get::<String,_>("runtime").ok()?.as_str()).ok()?;
            if cfg.provider!=Provider::Standalone{return None}
            Some(if crate::features::enabled("public_monitor"){"@public".to_owned()}else{cfg.origins.first()?.id.clone()})
        });
        let failure_rows=if let Some(origin)=selected{
            sqlx::query("SELECT origin_id,ts,latency,status_code,detail FROM op_checks WHERE site_id=$1 AND ts >= $2 AND ts <= $3 AND ok=0 AND origin_id=$4 ORDER BY ts DESC,origin_id LIMIT 30")
                .bind(site).bind(since).bind(until).bind(origin).fetch_all(&self.pool).await?
        }else{
            sqlx::query("SELECT origin_id,ts,latency,status_code,detail FROM op_checks WHERE site_id=$1 AND ts >= $2 AND ts <= $3 AND ok=0 ORDER BY ts DESC,origin_id LIMIT 30")
                .bind(site).bind(since).bind(until).fetch_all(&self.pool).await?
        };
        let failures=failure_rows.iter().map(|r|Ok(FailedCheck{origin_id:r.try_get("origin_id")?,ts:r.try_get("ts")?,latency:r.try_get("latency")?,status_code:r.try_get("status_code")?,detail:r.try_get("detail")?})).collect::<Result<Vec<_>>>()?;
        Ok(Report { failures,since,until,bucket_seconds,buckets:buckets?,events:events? })
    }
    pub async fn retention(&self) -> Result<i64> { Ok(sqlx::query_scalar("SELECT retention_days FROM op_settings WHERE id=1").fetch_one(&self.pool).await?) }
    pub async fn set_retention(&self, days: i64) -> Result<()> {
        ensure!((1..=90).contains(&days), "保留天数应为 1–90 天");
        sqlx::query("UPDATE op_settings SET retention_days=$1 WHERE id=1").bind(days).execute(&self.pool).await?; Ok(())
    }
    async fn prune_rows(&self, sql: &str, cutoff: i64) -> Result<u64> {
        const BATCH: i64 = 1000;
        let mut total=0;
        loop {
            let n=sqlx::query(sql).bind(cutoff).bind(BATCH).execute(&self.pool).await?.rows_affected();
            total+=n;
            if n<BATCH as u64 { return Ok(total); }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    // Keep existing retention and bounded row deletion; only the manual
    // reclaim target changes. PostgreSQL autovacuum remains enabled.
    pub async fn prune(&self) -> Result<()> {
        let cutoff=now()-self.retention().await?*86400;
        let (checks,events)={
            // Checks may be a hypertable: CTIDs can repeat across chunks.
            // The outer timestamp predicate also lets DELETE prune recent chunks.
            // Events remain a plain PostgreSQL table.
            (
                "DELETE FROM op_checks WHERE ts < $1 AND (site_id,origin_id,ts) IN (SELECT site_id,origin_id,ts FROM op_checks WHERE ts < $1 ORDER BY ts LIMIT $2)",
                "DELETE FROM op_events WHERE ctid = ANY(ARRAY(SELECT ctid FROM op_events WHERE ts < $1 ORDER BY ts LIMIT $2))",
            )
        };
        let checks=self.prune_rows(checks,cutoff).await?;
        let events=self.prune_rows(events,cutoff).await?;
        if checks>0 || events>0 { tracing::info!(checks,events,"expired monitoring history deleted"); }
        // Notification outbox continues to use PostgreSQL autovacuum.
        if let Some(sql)=prune_reclaim_sql(checks,events){
            sqlx::raw_sql(sql).execute(&self.pool).await.context("PostgreSQL space reclamation failed")?;
        }
        sqlx::query("DELETE FROM op_auth_sessions WHERE expires_at<=$1").bind(now()).execute(&self.pool).await?;
        Ok(())
    }
}

#[cfg(test)]
#[tokio::test]
#[ignore = "requires three empty isolated PostgreSQL fixture databases"]
async fn timescaledb_mandatory_postgres_bootstrap_contract() {
    use std::env::var;
    
    let plain_url = var("ORIGINPILOT_FIXTURE_PLAIN").unwrap();
    let fresh_url = var("ORIGINPILOT_FIXTURE_FRESH").unwrap();
    let legacy_url = var("ORIGINPILOT_FIXTURE_LEGACY").unwrap();
    let plain = PgPoolOptions::new().max_connections(1).connect(&plain_url).await.unwrap();
    let fresh = PgPoolOptions::new().max_connections(1).connect(&fresh_url).await.unwrap();
    let legacy = PgPoolOptions::new().max_connections(1).connect(&legacy_url).await.unwrap();
    for (pool, name) in [(&plain, "op_ts_plain"), (&fresh, "op_ts_fresh"), (&legacy, "op_ts_legacy")] {
        let db: String = sqlx::query_scalar("SELECT current_database()::text").fetch_one(pool).await.unwrap();
        assert_eq!(db, name, "refusing nonfixture database");
        let empty: bool = sqlx::query_scalar("SELECT to_regclass('public.op_checks') IS NULL")
            .fetch_one(pool).await.unwrap();
        assert!(empty, "refusing nonempty fixture");
    }
    let err = Db::connect(&plain_url).await.err().expect("ordinary PostgreSQL rejected");
    assert!(format!("{err:#}").contains("requires the TimescaleDB extension"));
    let untouched: bool = sqlx::query_scalar("SELECT to_regclass('public.op_schema_version') IS NULL")
        .fetch_one(&plain).await.unwrap();
    assert!(untouched);

    let fresh_db = Db::connect(&fresh_url).await.expect("fresh TimescaleDB bootstrap");
    let mut tx = fresh_db.pool.begin().await.unwrap();
    timescale_check_dimension(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    assert!(Db::connect(&fresh_url).await.is_ok(), "repeat startup");

    sqlx::raw_sql(include_str!("schema.sql")).execute(&legacy).await.unwrap();
    sqlx::raw_sql("CREATE TABLE op_schema_version(id bigint PRIMARY KEY,version bigint NOT NULL);
        INSERT INTO op_schema_version VALUES(1,7);
        INSERT INTO op_sites VALUES('a','r:a','{}','{}','{}',100);
        INSERT INTO op_checks VALUES('a','@public',100,1,1,17,200,''),('a','@public',86500,0,1,35,502,'');")
        .execute(&legacy).await.unwrap();
    let err = Db::connect(&legacy_url).await.err().expect("legacy table must not auto-convert");
    assert!(format!("{err:#}").contains("尚未导入安装状态"));
    let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM op_checks").fetch_one(&legacy).await.unwrap();
    assert_eq!(before, 2);
    sqlx::raw_sql("BEGIN;
        LOCK TABLE public.op_sites IN SHARE ROW EXCLUSIVE MODE;
        SELECT create_hypertable('public.op_checks'::regclass, by_range('ts',86400::bigint),
            if_not_exists=>TRUE, migrate_data=>TRUE, create_default_indexes=>FALSE)::text;
        COMMIT;").execute(&legacy).await.unwrap();
    let err = Db::connect(&legacy_url).await.err().expect("hypertable conversion does not silently adopt old auth");
    assert!(format!("{err:#}").contains("尚未导入安装状态"));
    let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM op_checks").fetch_one(&legacy).await.unwrap();
    assert_eq!(after, before);
}


#[cfg(test)]
#[tokio::test]
#[ignore = "requires the empty op_ts_fresh TimescaleDB fixture"]
async fn timescaledb_reports_during_probe_retention() {
    
    let url = std::env::var("ORIGINPILOT_FIXTURE_FRESH").unwrap();
    let db = Db::connect(&url).await.unwrap();
    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&db.pool).await.unwrap();
    assert_eq!(database, "op_ts_fresh");
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM op_sites")
        .fetch_one(&db.pool).await.unwrap();
    assert_eq!(existing, 0, "only run on an empty application fixture");
    sqlx::query("INSERT INTO op_sites VALUES('load','r:load','{}','{}','{}',$1)")
        .bind(now()).execute(&db.pool).await.unwrap();
    for cutoff in [now()-12000, now()-86400*60] {
        sqlx::query("INSERT INTO op_checks
            SELECT 'load','@public',$1+i,1,1,20,200,'' FROM generate_series(1,12000) i")
            .bind(cutoff).execute(&db.pool).await.unwrap();
    }
    let mut readers = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let local = db.clone();
        readers.spawn(async move {
            let mut ms = Vec::new();
            for _ in 0..12 {
                let tick = Instant::now();
                let r = local.report("load", 24).await.unwrap();
                assert_eq!(r.buckets.iter().map(|b| b.total).sum::<i64>(), 12000);
                ms.push(tick.elapsed().as_secs_f64()*1000.0);
            }
            ms
        });
    }
    db.prune().await.unwrap();
    let mut ms = Vec::new();
    while let Some(r) = readers.join_next().await { ms.extend(r.unwrap()); }
    ms.sort_by(f64::total_cmp);
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM op_checks")
        .fetch_one(&db.pool).await.unwrap();
    assert_eq!(remaining, 12000);
    assert_eq!(ms.len(), 48);
    println!("ORIGINPILOT_APP_CONCURRENT_PASS readers=4 reports=48 p95_ms={:.3} retained={remaining}", ms[45]);
}

#[cfg(test)]
#[tokio::test]
#[ignore = "requires an isolated plain PostgreSQL fixture"]
async fn missing_timescale_database_is_not_created() {
    
    let plain_url = std::env::var("ORIGINPILOT_FIXTURE_PLAIN").unwrap();
    let pool = PgPoolOptions::new().max_connections(1).connect(&plain_url).await.unwrap();
    let db: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(db, "op_ts_plain");
    let name = "op_ts_missing_never_created";
    let missing = || sqlx::query_scalar::<_, bool>("SELECT NOT EXISTS (SELECT 1 FROM pg_database WHERE datname=$1)")
        .bind(name).fetch_one(&pool);
    assert!(missing().await.unwrap());
    let mut url: url::Url = plain_url.parse().unwrap();
    url.set_path(&format!("/{name}"));
    let err = Db::connect(url.as_str()).await.err().expect("missing database rejected");
    assert!(format!("{err:#}").contains("provision the database and install TimescaleDB"));
    assert!(missing().await.unwrap());
}

#[cfg(test)]
pub(crate) async fn test_url()->String {
    // Native tests may create databases only on the explicit isolated CI service.
    let mut url:url::Url=std::env::var("OP_TS_TEST_CONTROL_URL")
        .expect("set OP_TS_TEST_CONTROL_URL to the isolated disposable Timescale test service")
        .parse().unwrap();
    assert!(matches!(url.host_str(),Some("postgres"|"localhost"|"127.0.0.1")) && url.path()=="/postgres");
    let control=PgPoolOptions::new().max_connections(1).connect(url.as_str()).await.unwrap();
    let name=format!("op_test_{}",crate::model::id().replace("-",""));
    assert!(name.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'_'));
    sqlx::query(&format!("CREATE DATABASE \"{name}\" TEMPLATE template0")).execute(&control).await.unwrap();
    control.close().await;
    url.set_path(&format!("/{name}"));
    let bootstrap=PgPoolOptions::new().max_connections(1).connect(url.as_str()).await.unwrap();
    sqlx::query("CREATE EXTENSION timescaledb").execute(&bootstrap).await.unwrap();
    bootstrap.close().await;
    url.to_string()
}
#[cfg(test)]
pub(crate) async fn test_db()->Db {
    let url=test_url().await;
    Db::connect(&url).await.unwrap()
}

// Independent, unactivated origin notification persistence prerequisite.
// Incarnation is supplied by a future verified configuration-lifecycle owner;
// it MUST be fresh and never reused, including when a site/origin ID is recreated.
// Existing mutable business IDs alone are not incarnations; this inert store cannot
// establish that binding or prevent a future caller from reusing an old generation.
// these internal methods do not derive it from arbitrary history or infer
// notification delivery. Existing runtime/health/event writers remain untouched.
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
struct OriginAlertState {
    incarnation: String,
    revision: i64,
    state: i16, // 0 unknown, 1 clear, 2 open (actual inserted down event)
    down_event_id: Option<String>,
}

#[allow(dead_code)]
async fn insert_origin_alert_state(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,site:&str,origin:&str,incarnation:&str)->Result<bool>{
    ensure!(!site.is_empty()&&!origin.is_empty()&&!incarnation.is_empty(),"origin alert identity missing");
    let changed=sqlx::query("INSERT INTO op_origin_alert_state(site_id,origin_id,incarnation) VALUES($1,$2,$3) ON CONFLICT(site_id,origin_id) DO NOTHING")
        .bind(site).bind(origin).bind(incarnation).execute(&mut **tx).await?.rows_affected();
    Ok(changed==1)
}

#[allow(dead_code)]
async fn read_origin_alert_state(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,site:&str,origin:&str)->Result<Option<OriginAlertState>>{
    let row=sqlx::query("SELECT incarnation,revision,state,down_event_id FROM op_origin_alert_state WHERE site_id=$1 AND origin_id=$2")
        .bind(site).bind(origin).fetch_optional(&mut **tx).await?;
    let Some(row)=row else{return Ok(None)};
    Ok(Some(OriginAlertState{incarnation:row.try_get("incarnation")?,revision:row.try_get("revision")?,state:row.try_get("state")?,down_event_id:row.try_get("down_event_id")?}))
}

// A future caller must make a separately validated lifecycle decision and
// settle an actual insertion receipt INSIDE this same transaction. This CAS
// is only storage; it does not establish whether any notification was queued.
// A changed incarnation starts Unknown, never inherits a former incident.
#[allow(dead_code)]
async fn compare_replace_origin_alert_state(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,site:&str,origin:&str,expected:&OriginAlertState,next_incarnation:&str,next_state:i16,down_event_id:Option<&str>)->Result<bool>{
    ensure!(!next_incarnation.is_empty()&&expected.revision>=0&&expected.revision<i64::MAX,"invalid origin alert revision or incarnation");
    ensure!((next_state==2&&down_event_id.is_some_and(|id|!id.is_empty()))||((0..=1).contains(&next_state)&&down_event_id.is_none()),"invalid origin alert state");
    ensure!(next_incarnation==expected.incarnation||next_state==0,"new origin alert incarnation must start unknown");
    let changed=sqlx::query("UPDATE op_origin_alert_state SET incarnation=$5,revision=revision+1,state=$6,down_event_id=$7 WHERE site_id=$1 AND origin_id=$2 AND incarnation=$3 AND revision=$4")
        .bind(site).bind(origin).bind(&expected.incarnation).bind(expected.revision).bind(next_incarnation).bind(next_state).bind(down_event_id)
        .execute(&mut **tx).await?.rows_affected();
    Ok(changed==1)
}

#[cfg(test)]
#[tokio::test]
async fn origin_alert_store_compare_and_swap_isolated_transaction(){
    let db=test_db().await;
    let site="synthetic-origin-alert-cas";
    let origin="fixture-origin";
    // Same ordinary isolated DB fixture shape as existing db.rs tests.
    sqlx::query("INSERT INTO op_sites VALUES($1,$2,'{}','{}','{}',100)")
        .bind(site).bind("fixture:origin-alert-cas").execute(&db.pool).await.unwrap();
    let version:i64=sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(&db.pool).await.unwrap();
    assert_eq!(version,SCHEMA_VERSION);
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_origin_alert_state(&mut tx,site,origin).await.unwrap().is_none());
    assert!(insert_origin_alert_state(&mut tx,site,origin,"generation-a").await.unwrap());
    assert!(!insert_origin_alert_state(&mut tx,site,origin,"generation-b").await.unwrap());
    let initial=read_origin_alert_state(&mut tx,site,origin).await.unwrap().unwrap();
    assert_eq!(initial,OriginAlertState{incarnation:"generation-a".into(),revision:0,state:0,down_event_id:None});
    tx.commit().await.unwrap();

    let mut a=db.pool.begin().await.unwrap();
    let expected_a=read_origin_alert_state(&mut a,site,origin).await.unwrap().unwrap();
    let mut b=db.pool.begin().await.unwrap();
    let expected_b=read_origin_alert_state(&mut b,site,origin).await.unwrap().unwrap();
    assert_eq!(expected_a,expected_b);
    assert!(compare_replace_origin_alert_state(&mut a,site,origin,&expected_a,"generation-a",2,Some("synthetic-receipt-a")).await.unwrap());
    a.commit().await.unwrap();
    assert!(!compare_replace_origin_alert_state(&mut b,site,origin,&expected_b,"generation-a",1,None).await.unwrap());
    b.rollback().await.unwrap();

    let mut tx=db.pool.begin().await.unwrap();
    let opened=read_origin_alert_state(&mut tx,site,origin).await.unwrap().unwrap();
    assert_eq!(opened,OriginAlertState{incarnation:"generation-a".into(),revision:1,state:2,down_event_id:Some("synthetic-receipt-a".into())});
    assert!(compare_replace_origin_alert_state(&mut tx,site,origin,&opened,"generation-a",1,None).await.unwrap());
    tx.rollback().await.unwrap();

    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_origin_alert_state(&mut tx,site,origin).await.unwrap(),Some(opened.clone()));
    assert!(compare_replace_origin_alert_state(&mut tx,site,origin,&opened,"generation-b",2,Some("must-not-inherit")).await.is_err());
    assert!(compare_replace_origin_alert_state(&mut tx,site,origin,&opened,"generation-b",0,None).await.unwrap());
    tx.commit().await.unwrap();

    let mut tx=db.pool.begin().await.unwrap();
    assert!(!compare_replace_origin_alert_state(&mut tx,site,origin,&opened,"generation-a",1,None).await.unwrap());
    let replacement=read_origin_alert_state(&mut tx,site,origin).await.unwrap().unwrap();
    assert_eq!(replacement,OriginAlertState{incarnation:"generation-b".into(),revision:2,state:0,down_event_id:None});
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn origin_alert_v9_migration_conflict_rollback_and_v10_preserves_existing_rows(){
    let db=test_db().await; // creates a unique DB on the explicit disposable CI service
    let database:String=sqlx::query_scalar("SELECT current_database()").fetch_one(&db.pool).await.unwrap();
    assert!(database.starts_with("op_test_"));
    let site="fixture-origin-migration";
    let runtime=r#"{"status":"waiting","last_cycle":123}"#;
    sqlx::query("INSERT INTO op_sites VALUES($1,$2,'{}','{}',$3,100)")
        .bind(site).bind("fixture:origin-alert-migration").bind(runtime).execute(&db.pool).await.unwrap();
    sqlx::query("INSERT INTO op_events(id,site_id,ts,kind,message,from_origin,to_origin,request_id) VALUES('migration-event',$1,100,'fixture','before migration','','','')")
        .bind(site).execute(&db.pool).await.unwrap();
    sqlx::query("INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail) VALUES($1,'fixture-origin',100,1,0,2,200,'before probe')")
        .bind(site).execute(&db.pool).await.unwrap();
    sqlx::query("INSERT INTO op_notification_outbox(event_id,queued_at,kind,payload) VALUES('migration-queued',100,'fixture','{}')")
        .execute(&db.pool).await.unwrap();

    // v10 changes only the empty new table/version. Reverse those two effects
    // in this newly created fixture to exactly stage the ordinary v9 shape.
    let mut tx=db.pool.begin().await.unwrap();
    let empty:i64=sqlx::query_scalar("SELECT count(*) FROM op_origin_alert_state").fetch_one(&mut *tx).await.unwrap();
    assert_eq!(empty,0);
    let v:i64=sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(&mut *tx).await.unwrap();
    assert_eq!(v,SCHEMA_VERSION);
    let evidence_empty:i64=sqlx::query_scalar("SELECT count(*) FROM op_origin_alert_evidence").fetch_one(&mut *tx).await.unwrap();
    assert_eq!(evidence_empty,0);
    sqlx::query("DROP TABLE op_origin_alert_evidence").execute(&mut *tx).await.unwrap();
    sqlx::query("DROP TABLE op_origin_alert_state").execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE op_schema_version SET version=9 WHERE id=1").execute(&mut *tx).await.unwrap();
    // A genuinely incompatible same-name fixture must make migration fail,
    // never silently promote the schema version or overwrite existing data.
    sqlx::query("CREATE TABLE op_origin_alert_state(fixture_marker TEXT NOT NULL)").execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO op_origin_alert_state VALUES('preserve conflict')").execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    assert!(migrate(&db.pool).await.is_err());
    let v:i64=sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(&db.pool).await.unwrap();
    assert_eq!(v,9);
    let marker:String=sqlx::query_scalar("SELECT fixture_marker FROM op_origin_alert_state").fetch_one(&db.pool).await.unwrap();
    assert_eq!(marker,"preserve conflict");
    async fn existing(pool:&PgPool,site:&str,runtime:&str){
        let actual:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(site).fetch_one(pool).await.unwrap();
        assert_eq!(actual,runtime);
        let msg:String=sqlx::query_scalar("SELECT message FROM op_events WHERE id='migration-event'").fetch_one(pool).await.unwrap();
        assert_eq!(msg,"before migration");
        let detail:String=sqlx::query_scalar("SELECT detail FROM op_checks WHERE site_id=$1 AND origin_id='fixture-origin' AND ts=100").bind(site).fetch_one(pool).await.unwrap();
        assert_eq!(detail,"before probe");
        let payload:String=sqlx::query_scalar("SELECT payload FROM op_notification_outbox WHERE event_id='migration-queued'").fetch_one(pool).await.unwrap();
        assert_eq!(payload,"{}");
    }
    existing(&db.pool,site,runtime).await;
    // Drop only the deliberately incompatible table from this isolated fixture.
    sqlx::query("DROP TABLE op_origin_alert_state").execute(&db.pool).await.unwrap();
    migrate(&db.pool).await.unwrap();
    let v:i64=sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(&db.pool).await.unwrap();
    assert_eq!(v,SCHEMA_VERSION);
    existing(&db.pool,site,runtime).await;
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_origin_alert_state(&mut tx,site,"fixture-origin").await.unwrap().is_none());
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn origin_alert_store_site_foreign_key_and_recreation_isolated(){
    let db=test_db().await;
    let database:String=sqlx::query_scalar("SELECT current_database()").fetch_one(&db.pool).await.unwrap();
    assert!(database.starts_with("op_test_"));
    let mut tx=db.pool.begin().await.unwrap();
    assert!(insert_origin_alert_state(&mut tx,"absent-fixture-site","fixture-origin","generation-a").await.is_err());
    tx.rollback().await.unwrap(); // PostgreSQL FK violation aborts this transaction

    let site="fixture-site-lifecycle";
    let origin="fixture-origin";
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_origin_alert_state(&mut tx,"absent-fixture-site",origin).await.unwrap().is_none());
    sqlx::query("INSERT INTO op_sites VALUES($1,$2,'{}','{}','{}',100)")
        .bind(site).bind("fixture:origin-alert-lifecycle").execute(&mut *tx).await.unwrap();
    assert!(insert_origin_alert_state(&mut tx,site,origin,"generation-old").await.unwrap());
    let initial=read_origin_alert_state(&mut tx,site,origin).await.unwrap().unwrap();
    assert!(compare_replace_origin_alert_state(&mut tx,site,origin,&initial,"generation-old",2,Some("synthetic-old-receipt")).await.unwrap());
    tx.commit().await.unwrap();

    let mut tx=db.pool.begin().await.unwrap();
    let old=read_origin_alert_state(&mut tx,site,origin).await.unwrap().unwrap();
    assert_eq!(old.state,2);
    let deleted=sqlx::query("DELETE FROM op_sites WHERE id=$1").bind(site).execute(&mut *tx).await.unwrap().rows_affected();
    assert_eq!(deleted,1);
    assert!(read_origin_alert_state(&mut tx,site,origin).await.unwrap().is_none());
    sqlx::query("INSERT INTO op_sites VALUES($1,$2,'{}','{}','{}',101)")
        .bind(site).bind("fixture:origin-alert-lifecycle").execute(&mut *tx).await.unwrap();
    assert!(insert_origin_alert_state(&mut tx,site,origin,"generation-new").await.unwrap());
    assert!(!compare_replace_origin_alert_state(&mut tx,site,origin,&old,"generation-old",1,None).await.unwrap());
    // Old generation revision zero versus recreated revision zero proves that
    // the incarnation comparison is independently necessary, not just revision.
    assert_eq!(initial.revision,0);
    assert!(!compare_replace_origin_alert_state(&mut tx,site,origin,&initial,"generation-old",1,None).await.unwrap());
    let fresh=read_origin_alert_state(&mut tx,site,origin).await.unwrap().unwrap();
    assert_eq!(fresh,OriginAlertState{incarnation:"generation-new".into(),revision:0,state:0,down_event_id:None});
    tx.commit().await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_origin_alert_state(&mut tx,site,origin).await.unwrap(),Some(fresh));
    tx.rollback().await.unwrap();
}

// Common ordinary monitor SQL; legacy commit retains its original order.
async fn insert_monitor_samples(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,site:&str,samples:&[(String,Sample)])->Result<()>{
        for batch in samples.chunks(100) {
            let sql = format!("INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail) VALUES {} ON CONFLICT(site_id,origin_id,ts) DO NOTHING", placeholders(batch.len(), 8));
            let mut query = sqlx::query(&sql);
            for (origin, s) in batch {
                query = query.bind(site).bind(origin).bind(s.ts).bind(i64::from(s.ok))
                    .bind(i64::from(s.eligible)).bind(s.latency).bind(s.status_code).bind(&s.detail);
            }
            query.execute(&mut **tx).await?;
        }
    Ok(())
}
async fn write_monitor_runtime(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,site:&str,rt:&Runtime)->Result<()>{
    sqlx::query("UPDATE op_sites SET runtime=$1 WHERE id=$2").bind(serde_json::to_string(rt)?).bind(site).execute(&mut **tx).await?;
    Ok(())
}
async fn insert_monitor_events(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,events:&[Event])->Result<()>{
        for batch in events.chunks(100) {
            let sql = format!("INSERT INTO op_events(id,site_id,ts,kind,message,from_origin,to_origin,request_id) VALUES {}", placeholders(batch.len(), 8));
            let mut query = sqlx::query(&sql);
            for e in batch {
                query = query.bind(&e.id).bind(&e.site_id).bind(e.ts).bind(&e.kind).bind(&e.message)
                    .bind(&e.from_origin).bind(&e.to_origin).bind(&e.request_id);
            }
            query.execute(&mut **tx).await?;
        }
    Ok(())
}

mod origin_alert_evidence_store {
use super::*;
// A receipt can only be constructed by the new, unactivated insertion path.
// It describes actual rows inserted in THIS transaction, not observations
// found in historical data and not a notification delivery acknowledgement.
#[allow(dead_code)]
struct InsertedAlertSamples{site:String,rows:std::collections::BTreeMap<(String,i64),Vec<u8>>}
fn alert_sample_digest(sample:&Sample)->Result<Vec<u8>>{
    use sha2::{Digest,Sha256};
    Ok(Sha256::digest(serde_json::to_vec(sample)?).to_vec())
}
#[allow(dead_code)]
async fn insert_alert_sample_receipts(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,site:&str,samples:&[(String,Sample)])->Result<InsertedAlertSamples>{
    let mut expected=std::collections::BTreeMap::new();
    for (origin,sample) in samples{
        ensure!(!origin.is_empty()&&sample.ts>0&&expected.insert((origin.clone(),sample.ts),alert_sample_digest(sample)?).is_none(),"duplicate or invalid alert sample input");
    }
    let mut rows=std::collections::BTreeMap::new();
    for batch in samples.chunks(100){
        let sql=format!("INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail) VALUES {} ON CONFLICT(site_id,origin_id,ts) DO NOTHING RETURNING origin_id,ts",placeholders(batch.len(),8));
        let mut query=sqlx::query(&sql);
        for (origin,sample) in batch{
            query=query.bind(site).bind(origin).bind(sample.ts).bind(i64::from(sample.ok)).bind(i64::from(sample.eligible)).bind(sample.latency).bind(sample.status_code).bind(&sample.detail);
        }
        for row in query.fetch_all(&mut **tx).await?{
            let key=(row.try_get::<String,_>("origin_id")?,row.try_get::<i64,_>("ts")?);
            let digest=expected.get(&key).ok_or_else(||anyhow!("unknown inserted alert sample"))?;
            ensure!(rows.insert(key,digest.clone()).is_none(),"duplicate inserted alert sample receipt");
        }
    }
    Ok(InsertedAlertSamples{site:site.into(),rows})
}

#[allow(dead_code)]
#[derive(Clone,Debug,PartialEq,Eq)]
struct AlertSourceStamp{site:String,origin:String,incarnation:String,ts:i64,digest:Vec<u8>,kind:AlertSourceKind,members:Vec<AlertMemberStamp>}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum AlertSourceKind{RawDirect,CertifiedAggregate}
impl AlertSourceKind{
    fn code(self)->i16{match self{Self::RawDirect=>0,Self::CertifiedAggregate=>1}}
    fn from_code(value:i16)->Result<Self>{match value{0=>Ok(Self::RawDirect),1=>Ok(Self::CertifiedAggregate),_=>Err(anyhow!("invalid alert source kind"))}}
}
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
struct AlertMemberStamp{origin:String,incarnation:String,ts:i64,digest:Vec<u8>}
impl AlertSourceStamp{
    fn validate(&self)->Result<()>{
        ensure!(!self.site.is_empty()&&!self.origin.is_empty()&&!self.incarnation.is_empty()&&self.ts>0&&self.digest.len()==32,"invalid alert source stamp");
        match self.kind{
            AlertSourceKind::RawDirect=>ensure!(self.members.is_empty(),"raw source carries members"),
            AlertSourceKind::CertifiedAggregate=>{
                ensure!(!self.members.is_empty(),"aggregate source missing member certificate");
                ensure!(self.members.iter().all(|m|!m.origin.is_empty()&&m.origin!=self.origin&&!m.incarnation.is_empty()&&m.ts>0&&m.ts<=self.ts&&m.digest.len()==32),"invalid aggregate source member");
                ensure!(self.members.windows(2).all(|pair|pair[0].origin<pair[1].origin),"unordered/duplicate aggregate source member");
            }
        }
        Ok(())
    }
    fn same_generation(&self,old:&Self)->bool{
        self.site==old.site&&self.origin==old.origin&&self.incarnation==old.incarnation&&self.kind==old.kind&&
        self.members.len()==old.members.len()&&self.members.iter().zip(&old.members).all(|(a,b)|a.origin==b.origin&&a.incarnation==b.incarnation)
    }
    fn advances(&self,old:&Self)->bool{
        self.ts>old.ts&&self.members.iter().zip(&old.members).all(|(a,b)|a.ts>b.ts)
    }
}
#[allow(dead_code)]
#[derive(Clone,Debug,PartialEq,Eq)]
struct AlertEvidence{
    incarnation:String,revision:i64,observer_epoch:String,observed_ts:i64,
    source:AlertSourceStamp,direct:bool,fails:i16,successes:i16,
}
#[allow(dead_code)]
async fn read_alert_evidence(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,site:&str,origin:&str)->Result<Option<AlertEvidence>>{
    let row=sqlx::query("SELECT incarnation,revision,observer_epoch,observed_ts,source_site,source_origin,source_incarnation,source_ts,source_digest,source_kind,source_members::text AS source_members,direct,fails,successes FROM op_origin_alert_evidence WHERE site_id=$1 AND origin_id=$2").bind(site).bind(origin).fetch_optional(&mut **tx).await?;
    let Some(r)=row else{return Ok(None)};
    let source=AlertSourceStamp{site:r.try_get("source_site")?,origin:r.try_get("source_origin")?,incarnation:r.try_get("source_incarnation")?,ts:r.try_get("source_ts")?,digest:r.try_get("source_digest")?,kind:AlertSourceKind::from_code(r.try_get("source_kind")?)?,members:serde_json::from_str(&r.try_get::<String,_>("source_members")?)?};
    source.validate()?;
    Ok(Some(AlertEvidence{incarnation:r.try_get("incarnation")?,revision:r.try_get("revision")?,observer_epoch:r.try_get("observer_epoch")?,observed_ts:r.try_get("observed_ts")?,source,direct:r.try_get("direct")?,fails:r.try_get("fails")?,successes:r.try_get("successes")?}))
}

// Caller must hold destination parent lock after existing op_checks insertion.
// Representative relationship/actual probe configuration is still an engine
// prerequisite; this method verifies the exact *current direct* source stamp,
// under its parent lock, and will not trust arbitrary history or shared chains.
async fn verify_direct_alert_source(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,stamp:&AlertSourceStamp)->Result<()>{
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR SHARE").bind(&stamp.site).fetch_one(&mut **tx).await?;
    let state=read_origin_alert_state(tx,&stamp.site,&stamp.origin).await?.ok_or_else(||anyhow!("representative alert incarnation missing"))?;
    let evidence=read_alert_evidence(tx,&stamp.site,&stamp.origin).await?.ok_or_else(||anyhow!("representative direct evidence missing"))?;
    stamp.validate()?;
    ensure!(state.incarnation==stamp.incarnation&&evidence.incarnation==stamp.incarnation&&evidence.direct&&evidence.source==*stamp,"representative direct evidence changed");
    for member in &stamp.members{
        let state=read_origin_alert_state(tx,&stamp.site,&member.origin).await?.ok_or_else(||anyhow!("representative aggregate member missing"))?;
        ensure!(state.incarnation==member.incarnation,"representative aggregate member generation changed");
    }
    Ok(())
}

// The observer epoch is created once by the future monitor process. Changing
// it resets only evidence streaks, not incident state or prior sample stamp;
// actual process ownership/grace binding is not activated here.
#[allow(dead_code)]
#[cfg(test)]
async fn record_alert_evidence(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,site:&str,origin:&str,expected:&OriginAlertState,sample:&Sample,inserted:&InsertedAlertSamples,observer_epoch:&str,shared:Option<&AlertSourceStamp>,window:i64)->Result<Option<AlertEvidence>>{
    record_alert_observation(tx,site,origin,expected,sample,inserted,observer_epoch,shared,None,window).await
}
#[allow(dead_code)]
async fn record_alert_observation(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,site:&str,origin:&str,expected:&OriginAlertState,sample:&Sample,inserted:&InsertedAlertSamples,observer_epoch:&str,shared:Option<&AlertSourceStamp>,aggregate:Option<&AlertSourceStamp>,window:i64)->Result<Option<AlertEvidence>>{
    ensure!(inserted.site==site&&!observer_epoch.is_empty()&&window>0,"invalid alert evidence context");
    let digest=alert_sample_digest(sample)?;
    let Some(actual)=inserted.rows.get(&(origin.to_owned(),sample.ts)) else{return Ok(None)};
    ensure!(*actual==digest,"alert sample receipt digest mismatch");
    ensure!(read_origin_alert_state(tx,site,origin).await?.as_ref()==Some(expected),"origin alert state changed before evidence");
    ensure!(shared.is_none()||aggregate.is_none(),"mixed aggregate/shared provenance");
    let direct=shared.is_none();
    let source=if let Some(stamp)=shared{
        ensure!(stamp.site!=site&&stamp.ts==sample.ts&&stamp.digest==digest,"shared alert sample stamp mismatch");
        verify_direct_alert_source(tx,stamp).await?;
        stamp.clone()
    }else if let Some(stamp)=aggregate{
        ensure!(stamp.site==site&&stamp.origin==origin&&stamp.incarnation==expected.incarnation&&stamp.ts==sample.ts&&stamp.digest==digest&&stamp.kind==AlertSourceKind::CertifiedAggregate,"local aggregate provenance mismatch");
        stamp.clone()
    }else{AlertSourceStamp{site:site.into(),origin:origin.into(),incarnation:expected.incarnation.clone(),ts:sample.ts,digest,kind:AlertSourceKind::RawDirect,members:Vec::new()}};
    source.validate()?;
    let prior=read_alert_evidence(tx,site,origin).await?;
    if let Some(old)=&prior{
        ensure!(old.incarnation==expected.incarnation,"origin alert evidence incarnation changed");
        if sample.ts<=old.observed_ts{return Ok(None);}
        // A fresh aggregate clock must never turn an old member batch into
        // another observation, even when the process observer epoch changed.
        if source.same_generation(&old.source)&&!source.advances(&old.source){return Ok(None);}
        if source.site==old.source.site&&source.origin==old.source.origin&&source.incarnation==old.source.incarnation{
            ensure!(source.same_generation(&old.source),"source batch identity changed without incarnation replacement");
        }
    }
    let consecutive=prior.as_ref().is_some_and(|p|p.observer_epoch==observer_epoch&&p.direct==direct&&source.same_generation(&p.source)&&source.advances(&p.source)&&sample.ts.saturating_sub(p.observed_ts)<=window);
    let mut fails=if consecutive{prior.as_ref().unwrap().fails}else{0};
    let mut successes=if consecutive{prior.as_ref().unwrap().successes}else{0};
    if sample.ok{successes=(successes+1).min(20);fails=0;}else if sample.eligible{fails=(fails+1).min(20);successes=0;}else{fails=0;successes=0;}
    let revision=match &prior{Some(p)=>p.revision.checked_add(1).ok_or_else(||anyhow!("origin alert evidence revision exhausted"))?,None=>0};
    let row=if let Some(p)=&prior{
        sqlx::query("UPDATE op_origin_alert_evidence SET revision=$4,observer_epoch=$5,observed_ts=$6,source_site=$7,source_origin=$8,source_incarnation=$9,source_ts=$10,source_digest=$11,direct=$12,fails=$13,successes=$14,source_kind=$15,source_members=CAST($16 AS jsonb) WHERE site_id=$1 AND origin_id=$2 AND incarnation=$3 AND revision=$17")
            .bind(site).bind(origin).bind(&expected.incarnation).bind(revision).bind(observer_epoch).bind(sample.ts).bind(&source.site).bind(&source.origin).bind(&source.incarnation).bind(source.ts).bind(&source.digest).bind(direct).bind(fails).bind(successes).bind(source.kind.code()).bind(serde_json::to_string(&source.members)?).bind(p.revision).execute(&mut **tx).await?
    }else{
        sqlx::query("INSERT INTO op_origin_alert_evidence(site_id,origin_id,incarnation,revision,observer_epoch,observed_ts,source_site,source_origin,source_incarnation,source_ts,source_digest,direct,fails,successes,source_kind,source_members) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,CAST($16 AS jsonb)) ON CONFLICT(site_id,origin_id) DO NOTHING")
            .bind(site).bind(origin).bind(&expected.incarnation).bind(revision).bind(observer_epoch).bind(sample.ts).bind(&source.site).bind(&source.origin).bind(&source.incarnation).bind(source.ts).bind(&source.digest).bind(direct).bind(fails).bind(successes).bind(source.kind.code()).bind(serde_json::to_string(&source.members)?).execute(&mut **tx).await?
    };
    ensure!(row.rows_affected()==1,"origin alert evidence CAS changed");
    Ok(Some(AlertEvidence{incarnation:expected.incarnation.clone(),revision,observer_epoch:observer_epoch.into(),observed_ts:sample.ts,source,direct,fails,successes}))
}

#[cfg(test)]
#[tokio::test]
async fn origin_alert_evidence_actual_sample_receipts_shared_stamp_and_duplicate(){
    let db=test_db().await;
    let source="fixture-evidence-source";let dest="fixture-evidence-dest";let origin="fixture-origin";
    for site in [source,dest]{
        sqlx::query("INSERT INTO op_sites VALUES($1,$1,'{}','{}','{}',100)").bind(site).execute(&db.pool).await.unwrap();
        let mut tx=db.pool.begin().await.unwrap();
        assert!(insert_origin_alert_state(&mut tx,site,origin,&format!("{site}-generation")).await.unwrap());
        tx.commit().await.unwrap();
    }
    let sample=Sample{ts:101,ok:false,eligible:true,..Sample::default()};
    let mut tx=db.pool.begin().await.unwrap();
    let receipts=insert_alert_sample_receipts(&mut tx,source,&[(origin.into(),sample.clone())]).await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(source).fetch_one(&mut *tx).await.unwrap();
    let state=read_origin_alert_state(&mut tx,source,origin).await.unwrap().unwrap();
    let first=record_alert_evidence(&mut tx,source,origin,&state,&sample,&receipts,"boot-a",None,60).await.unwrap().unwrap();
    assert_eq!(first.fails,1);
    assert!(first.direct);
    tx.commit().await.unwrap();

    let mut tx=db.pool.begin().await.unwrap();
    let receipts=insert_alert_sample_receipts(&mut tx,source,&[(origin.into(),sample.clone())]).await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(source).fetch_one(&mut *tx).await.unwrap();
    assert!(record_alert_evidence(&mut tx,source,origin,&state,&sample,&receipts,"boot-b",None,60).await.unwrap().is_none());
    assert_eq!(read_alert_evidence(&mut tx,source,origin).await.unwrap(),Some(first.clone()));
    tx.commit().await.unwrap();

    let mut tx=db.pool.begin().await.unwrap();
    let receipts=insert_alert_sample_receipts(&mut tx,dest,&[(origin.into(),sample.clone())]).await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(dest).fetch_one(&mut *tx).await.unwrap();
    let dest_state=read_origin_alert_state(&mut tx,dest,origin).await.unwrap().unwrap();
    let consumed=record_alert_evidence(&mut tx,dest,origin,&dest_state,&sample,&receipts,"boot-dest",Some(&first.source),60).await.unwrap().unwrap();
    assert!(!consumed.direct);
    assert_eq!(consumed.source,first.source);
    tx.commit().await.unwrap();

    let second=Sample{ts:102,ok:false,eligible:true,..Sample::default()};
    let mut tx=db.pool.begin().await.unwrap();
    let receipts=insert_alert_sample_receipts(&mut tx,source,&[(origin.into(),second.clone())]).await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(source).fetch_one(&mut *tx).await.unwrap();
    let current=record_alert_evidence(&mut tx,source,origin,&state,&second,&receipts,"boot-b",None,60).await.unwrap().unwrap();
    assert_eq!(current.fails,1); // startup resets streak, no reused prior sample
    tx.commit().await.unwrap();

    let mut tx=db.pool.begin().await.unwrap();
    let receipts=insert_alert_sample_receipts(&mut tx,dest,&[(origin.into(),second.clone())]).await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(dest).fetch_one(&mut *tx).await.unwrap();
    assert!(record_alert_evidence(&mut tx,dest,origin,&dest_state,&second,&receipts,"boot-dest",Some(&first.source),60).await.is_err());
    tx.rollback().await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_alert_evidence(&mut tx,dest,origin).await.unwrap(),Some(consumed));
    tx.rollback().await.unwrap();
    // Exact OLD source stamp and sample (not just a digest mismatch) must be
    // rejected at a fresh consumer after the producer has advanced.
    let third="fixture-evidence-fresh-consumer";
    sqlx::query("INSERT INTO op_sites VALUES($1,$1,'{}','{}','{}',100)").bind(third).execute(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert!(insert_origin_alert_state(&mut tx,third,origin,"third-generation").await.unwrap());
    tx.commit().await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let receipts=insert_alert_sample_receipts(&mut tx,third,&[(origin.into(),sample.clone())]).await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(third).fetch_one(&mut *tx).await.unwrap();
    let state=read_origin_alert_state(&mut tx,third,origin).await.unwrap().unwrap();
    let error=record_alert_evidence(&mut tx,third,origin,&state,&sample,&receipts,"boot-third",Some(&first.source),60).await.unwrap_err();
    assert!(error.to_string().contains("representative direct evidence changed"));
    tx.rollback().await.unwrap();
    // Actual origin incarnation replacement must not inherit old evidence.
    // Existing FK protects the generation until its evidence is retired in
    // the same configuration transaction; this is an isolated fixture only.
    let mut tx=db.pool.begin().await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(source).fetch_one(&mut *tx).await.unwrap();
    let source_state=read_origin_alert_state(&mut tx,source,origin).await.unwrap().unwrap();
    assert!(compare_replace_origin_alert_state(&mut tx,source,origin,&source_state,"replacement-generation",0,None).await.is_err());
    tx.rollback().await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(source).fetch_one(&mut *tx).await.unwrap();
    let tx=retire_alert_evidence_then_replace(tx,source,origin,&source_state,"replacement-generation").await.unwrap();
    tx.commit().await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let receipts=insert_alert_sample_receipts(&mut tx,third,&[(origin.into(),second.clone())]).await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(third).fetch_one(&mut *tx).await.unwrap();
    assert!(record_alert_evidence(&mut tx,third,origin,&state,&second,&receipts,"boot-third",Some(&current.source),60).await.is_err());
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn origin_alert_v11_migration_conflict_preserves_v10_state(){
    let db=test_db().await;
    let database:String=sqlx::query_scalar("SELECT current_database()").fetch_one(&db.pool).await.unwrap();
    assert!(database.starts_with("op_test_"));
    let site="fixture-v10-state";let origin="fixture-origin";
    sqlx::query("INSERT INTO op_sites VALUES($1,$1,'{}','{}','{}',100)").bind(site).execute(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert!(insert_origin_alert_state(&mut tx,site,origin,"v10-generation").await.unwrap());
    let state=read_origin_alert_state(&mut tx,site,origin).await.unwrap().unwrap();
    assert!(compare_replace_origin_alert_state(&mut tx,site,origin,&state,&state.incarnation,2,Some("v10-receipt")).await.unwrap());
    let prior=read_origin_alert_state(&mut tx,site,origin).await.unwrap().unwrap();
    let empty:i64=sqlx::query_scalar("SELECT count(*) FROM op_origin_alert_evidence").fetch_one(&mut *tx).await.unwrap();
    assert_eq!(empty,0);
    // Reverse only the empty v11 fixture addition to stage the v10 shape.
    sqlx::query("DROP TABLE op_origin_alert_evidence").execute(&mut *tx).await.unwrap();
    sqlx::query("ALTER TABLE op_origin_alert_state DROP CONSTRAINT op_origin_alert_state_incarnation_unique").execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE op_schema_version SET version=10 WHERE id=1").execute(&mut *tx).await.unwrap();
    sqlx::query("CREATE TABLE op_origin_alert_evidence(marker TEXT NOT NULL)").execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO op_origin_alert_evidence VALUES('preserve conflict')").execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert!(migrate(&db.pool).await.is_err());
    let version:i64=sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(&db.pool).await.unwrap();
    assert_eq!(version,10);
    let marker:String=sqlx::query_scalar("SELECT marker FROM op_origin_alert_evidence").fetch_one(&db.pool).await.unwrap();
    assert_eq!(marker,"preserve conflict");
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conname='op_origin_alert_state_incarnation_unique')").fetch_one(&db.pool).await.unwrap();
    assert!(!exists);
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_origin_alert_state(&mut tx,site,origin).await.unwrap(),Some(prior.clone()));
    tx.rollback().await.unwrap();
    sqlx::query("DROP TABLE op_origin_alert_evidence").execute(&db.pool).await.unwrap();
    migrate(&db.pool).await.unwrap();
    let version:i64=sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(&db.pool).await.unwrap();
    assert_eq!(version,11);
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_origin_alert_state(&mut tx,site,origin).await.unwrap(),Some(prior));
    assert!(read_alert_evidence(&mut tx,site,origin).await.unwrap().is_none());
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn origin_alert_evidence_and_actual_notification_receipt_rollback_together(){
    let db=test_db().await;
    assert!(crate::features::enabled("notifications"));
    let cfg=crate::tests::config();
    let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down"]}).to_string()).execute(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let created=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();assert_eq!((created.state,created.revision,created.down_event_id),(0,0,None));
    // Own isolated synthetic state has an exhausted revision; the actual
    // notification insert must be undone if the final state CAS cannot succeed.
    sqlx::query("UPDATE op_origin_alert_state SET revision=$1 WHERE site_id=$2 AND origin_id=$3").bind(i64::MAX).bind(&site).bind(&origin).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    let sample=Sample{ts:111,ok:false,eligible:true,..Sample::default()};
    let mut tx=db.pool.begin().await.unwrap();
    let samples=insert_alert_sample_receipts(&mut tx,&site,&[(origin.clone(),sample.clone())]).await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(&site).fetch_one(&mut *tx).await.unwrap();
    let state=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();
    assert!(record_alert_evidence(&mut tx,&site,&origin,&state,&sample,&samples,"fixture-boot",None,60).await.unwrap().is_some());
    let event=Event::new(&site,"origin_down","synthetic transaction").transition(&origin,"","");
    let receipt=crate::notifications::enqueue_inserted_event_ids(&mut tx,&site,&[event.clone()]).await.unwrap();
    assert_eq!(receipt,vec![event.id.clone()]);
    assert!(compare_replace_origin_alert_state(&mut tx,&site,&origin,&state,&state.incarnation,2,Some(&event.id)).await.is_err());
    tx.rollback().await.unwrap();
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&event.id).fetch_one(&db.pool).await.unwrap();
    assert!(!exists);
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=111)").bind(&site).bind(&origin).fetch_one(&db.pool).await.unwrap();
    assert!(!exists);
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap().is_none());
    assert_eq!(read_origin_alert_state(&mut tx,&site,&origin).await.unwrap(),Some(state));
    tx.rollback().await.unwrap();
    // Repair only the synthetic exhausted state, retry the same ordinary
    // sample, and prove evidence + actual receipt + incident commit together.
    sqlx::query("UPDATE op_origin_alert_state SET revision=0 WHERE site_id=$1 AND origin_id=$2").bind(&site).bind(&origin).execute(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let samples=insert_alert_sample_receipts(&mut tx,&site,&[(origin.clone(),sample.clone())]).await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(&site).fetch_one(&mut *tx).await.unwrap();
    let state=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();
    let saved=record_alert_evidence(&mut tx,&site,&origin,&state,&sample,&samples,"fixture-boot",None,60).await.unwrap().unwrap();
    let receipt=crate::notifications::enqueue_inserted_event_ids(&mut tx,&site,&[event.clone()]).await.unwrap();
    assert_eq!(receipt,vec![event.id.clone()]);
    assert!(compare_replace_origin_alert_state(&mut tx,&site,&origin,&state,&state.incarnation,2,Some(&event.id)).await.unwrap());
    tx.commit().await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap(),Some(saved));
    let opened=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();
    assert_eq!(opened.down_event_id.as_deref(),Some(event.id.as_str()));
    assert_eq!(opened.state,2);
    let queued:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&event.id).fetch_one(&mut *tx).await.unwrap();
    assert!(queued);
    tx.rollback().await.unwrap();
}

// Exact mapping of engine::shared_rows, after its existing compatible check.
fn representative_alert_mapping(destination:&Config,source:&Config,dst_id:&str,src_id:&str)->bool{
    for group in &destination.origins{
        let Some(rep)=source.origins.iter().find(|r|r.target==group.target) else{return false;};
        if group.id==dst_id{return rep.id==src_id;}
        for member in &group.members{
            if member.id==dst_id{
                return rep.members.iter().find(|m|m.target==member.target).is_some_and(|m|m.id==src_id);
            }
        }
    }
    false
}

// Configuration coordinator must already own the parent write lock. This
// operation consumes that parent transaction and returns it ONLY on complete
// success. On error or cancellation (including savepoint.commit().await) the
// owned parent is dropped; the caller cannot continue and commit partial edits.
// No production writer calls this until the complete configuration integration.
#[allow(dead_code)]
pub(super) async fn retire_alert_evidence_then_replace<'a>(mut tx:sqlx::Transaction<'a,sqlx::Postgres>,site:&str,origin:&str,expected:&OriginAlertState,replacement:&str)->Result<sqlx::Transaction<'a,sqlx::Postgres>>{
    {
        let mut savepoint=sqlx::Acquire::begin(&mut tx).await?;
        ensure!(replacement!=expected.incarnation&&read_origin_alert_state(&mut savepoint,site,origin).await?.as_ref()==Some(expected),"alert incarnation replacement changed");
        sqlx::query("DELETE FROM op_origin_alert_evidence WHERE site_id=$1 AND origin_id=$2 AND incarnation=$3").bind(site).bind(origin).bind(&expected.incarnation).execute(&mut *savepoint).await?;
        ensure!(compare_replace_origin_alert_state(&mut savepoint,site,origin,expected,replacement,0,None).await?,"alert incarnation replacement CAS changed");
        savepoint.commit().await?;
    }
    Ok(tx)
}

#[allow(dead_code)]
pub(super) struct OriginAlertGenerationSnapshot{
    site:String,
    pub(super) config:String,
    pub(super) runtime:String,
    pub(super) states:std::collections::BTreeMap<String,OriginAlertState>,
}
async fn verify_generation_snapshot(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,site:&str,snapshot:&OriginAlertGenerationSnapshot)->Result<()>{
    ensure!(snapshot.site==site,"origin alert snapshot site changed");
    let ids:Vec<String>=sqlx::query_scalar("SELECT origin_id FROM op_origin_alert_state WHERE site_id=$1").bind(site).fetch_all(&mut **tx).await?;
    ensure!(ids.into_iter().collect::<std::collections::BTreeSet<_>>()==snapshot.states.keys().cloned().collect(),"origin alert identities changed");
    for (origin,expected) in &snapshot.states{
        ensure!(read_origin_alert_state(tx,site,origin).await?.as_ref()==Some(expected),"origin alert incarnation or revision changed");
    }
    Ok(())
}
#[allow(dead_code)]
pub(super) async fn prepare_generation_snapshot(db:&Db,site:&str,expected_config:&str,expected_runtime:&str)->Result<OriginAlertGenerationSnapshot>{
    let mut tx=db.pool.begin().await?;
    let row=sqlx::query("SELECT config,runtime FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(site).fetch_one(&mut *tx).await?;
    let config:String=row.try_get("config")?;
    let runtime:String=row.try_get("runtime")?;
    ensure!(config==expected_config&&runtime==expected_runtime,"origin alert generation source changed");
    let typed:Config=serde_json::from_str(&config)?;
    let identities=origin_alert_identity_map(&typed)?;
    let stored:Vec<String>=sqlx::query_scalar("SELECT origin_id FROM op_origin_alert_state WHERE site_id=$1").bind(site).fetch_all(&mut *tx).await?;
    ensure!(stored.iter().all(|id|identities.contains_key(id)),"unexpected origin alert identity");
    let mut states=std::collections::BTreeMap::new();
    for origin in identities.keys(){
        let state=match read_origin_alert_state(&mut tx,site,origin).await?{
            Some(state)=>state,
            None=>{
                ensure!(insert_origin_alert_state(&mut tx,site,origin,&crate::model::id()).await?,"origin alert incarnation inserted concurrently");
                read_origin_alert_state(&mut tx,site,origin).await?.ok_or_else(||anyhow!("origin alert initialization missing"))?
            }
        };
        states.insert(origin.clone(),state);
    }
    let snapshot=OriginAlertGenerationSnapshot{site:site.into(),config,runtime,states};
    verify_generation_snapshot(&mut tx,site,&snapshot).await?;
    tx.commit().await?;
    Ok(snapshot)
}
#[cfg(test)]
pub(super) async fn fixture_incarnation_snapshot(db:&Db,site:&str)->OriginAlertGenerationSnapshot{
    let row=sqlx::query("SELECT config,runtime FROM op_sites WHERE id=$1").bind(site).fetch_one(&db.pool).await.unwrap();
    let config:String=row.try_get("config").unwrap();let runtime:String=row.try_get("runtime").unwrap();
    prepare_generation_snapshot(db,site,&config,&runtime).await.unwrap()
}

// Only this controlled transaction may consume inserted sample receipts.
// Raw receipt construction/record helpers remain private to this module.
// It owns the SQL transaction; dropping, rollback, or consuming commit
// destroys the receipt map. A failed operation poisons commit, so a caller
// cannot catch an error and publish a half-written evidence/incident.
// Existing cache lock holders do not await database work while holding it.
// This guard is for the new inert finalizer only; old Db::commit stays as was.
// Failure before commit never touches this cache. An in-flight commit without
// acknowledgement invalidates rather than falsely updating last-cycle state.
struct HealthScheduleCommit<'a>{schedule:tokio::sync::MutexGuard<'a,ScheduleState>,acknowledged:bool}
impl HealthScheduleCommit<'_>{
    fn complete(mut self,site:&str,rt:&Runtime){
        self.schedule.epoch=self.schedule.epoch.wrapping_add(1);
        if let Some(entry)=self.schedule.sites.as_mut().and_then(|sites|sites.get_mut(site)){
            entry.last_cycle=rt.last_cycle;
            entry.last_cloud_attempt=rt.last_cloud_attempt;
            entry.pending=rt.pending.is_some();
        }
        self.acknowledged=true;
    }
}
impl Drop for HealthScheduleCommit<'_>{
    fn drop(&mut self){
        if !self.acknowledged{
            self.schedule.epoch=self.schedule.epoch.wrapping_add(1);
            self.schedule.sites=None;
            self.schedule.clear_retry();
        }
    }
}

// One process-local observer epoch; no batch or caller can rotate it.
// The future real engine must establish a single monitor owner and initialize
// its separate monotonic startup grace at process startup, not at every tick.
static ALERT_OBSERVER_EPOCH:std::sync::OnceLock<String>=std::sync::OnceLock::new();
fn process_alert_observer_epoch()->&'static str{
    ALERT_OBSERVER_EPOCH.get_or_init(crate::model::id).as_str()
}
// This process-wide marker is installed explicitly by the future scheduler
// startup, never by a per-site observation or configuration write. The
// production automatic path refuses to run until that initialization exists.
#[derive(Clone,Debug,PartialEq,Eq)]
struct AlertMonitorStart{epoch:String,started:std::time::Instant}
static ALERT_MONITOR_START:std::sync::OnceLock<AlertMonitorStart>=std::sync::OnceLock::new();
fn install_alert_monitor_start<'a>(slot:&'a std::sync::OnceLock<AlertMonitorStart>,epoch:&str,started:std::time::Instant)->&'a AlertMonitorStart{
    slot.get_or_init(||AlertMonitorStart{epoch:epoch.into(),started})
}
#[allow(dead_code)]
pub(super) fn initialize_alert_monitor_start(){
    install_alert_monitor_start(&ALERT_MONITOR_START,process_alert_observer_epoch(),std::time::Instant::now());
}
impl AlertMonitorStart{
    fn grace_active(&self,cfg:&Config,at:std::time::Instant)->Result<bool>{
        let elapsed=at.checked_duration_since(self.started).ok_or_else(||anyhow!("alert monitor clock moved before startup"))?;
        let seconds=cfg.interval.saturating_mul(u64::from(cfg.failure_count)).saturating_add(cfg.timeout)
            .max(cfg.timeout.saturating_mul(2)).min(60);
        Ok(elapsed<Duration::from_secs(seconds))
    }
}
#[allow(dead_code)]
pub(super) struct AlertEvidenceTransaction{
    tx:sqlx::Transaction<'static,sqlx::Postgres>,
    db:Db,
    inserted:InsertedAlertSamples,
    // Actual DB RETURNING rows are cloned only once, within this owned
    // transaction. Consumption of individual observations never alters the
    // immutable certification set used by their containing group.
    certification:std::collections::BTreeMap<(String,i64),Vec<u8>>,
    // Equal durable timestamps certify only when this transaction actually
    // advanced and recorded the raw member, never from a historical stamp.
    recorded_raw:std::collections::BTreeMap<(String,i64),AlertSourceStamp>,
    batch_inputs:Vec<(String,Sample)>,
    site:String,
    config:Config,
    observer_epoch:String,
    decision_at:i64,
    window:i64,
    poisoned:bool,
    representative_config:Option<Config>,
    receipt_audit:Vec<Event>,
    automatic_history:Option<Vec<Event>>,
    automatic_start:Option<AlertMonitorStart>,
    #[cfg(test)]
    explicit_fixture:bool,
    #[cfg(test)]
    pause_after_record:Option<(Arc<tokio::sync::Notify>,Arc<tokio::sync::Notify>)>,
    #[cfg(test)]
    pause_before_finalize:Option<(Arc<tokio::sync::Notify>,Arc<tokio::sync::Notify>)>,
}
#[allow(dead_code)]
enum AlertEvidenceAction{Hold,ClearUnknown,ClearKnownSilent,Down(Event),Up(Event)}
fn origin_lifecycle_allowed(provider:Provider,public_monitor:bool)->bool{
    provider!=Provider::Standalone||!public_monitor
}
enum AlertDecision<'a>{
    Automatic{marker:&'a AlertMonitorStart,at:Option<std::time::Instant>},
    #[cfg(test)]
    Explicit(AlertEvidenceAction),
}
impl AlertEvidenceTransaction{
    #[allow(dead_code)]
    async fn begin(db:&Db,site:&str,expected_config:&str,expected_runtime:&str,samples:&[(String,Sample)],decision_at:i64)->Result<Self>{
        let snapshot=prepare_generation_snapshot(db,site,expected_config,expected_runtime).await?;
        Self::begin_with_source(db,site,&snapshot,samples,decision_at,None).await
    }

    // Caller declares shared provenance only if the actual old probe path
    // selected it; local fallback passes None. Acquire both parent locks in
    // global site-ID order after sample insertion, before recording anything.
    #[allow(dead_code)]
    async fn begin_with_source(db:&Db,site:&str,snapshot:&OriginAlertGenerationSnapshot,samples:&[(String,Sample)],decision_at:i64,shared_site:Option<&str>)->Result<Self>{
        ensure!(snapshot.site==site,"origin alert snapshot site mismatch");
        let expected:Config=serde_json::from_str(&snapshot.config)?;
        if let Some(source)=shared_site{
            ensure!(source!=site&&expected.representative==source,"unbound representative evidence");
        }
        let mut tx=db.pool.begin().await?;
        let inserted=insert_alert_sample_receipts(&mut tx,site,samples).await?;
        let mut source_raw=None;
        if let Some(source)=shared_site.filter(|id|*id<site){
            source_raw=Some(sqlx::query_scalar::<_,String>("SELECT config FROM op_sites WHERE id=$1 FOR SHARE").bind(source).fetch_one(&mut *tx).await?);
        }
        let row=sqlx::query("SELECT config,runtime FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(site).fetch_one(&mut *tx).await?;
        let config:String=row.try_get("config")?;
        let runtime:String=row.try_get("runtime")?;
        ensure!(config==snapshot.config&&runtime==snapshot.runtime,"alert evidence parent snapshot changed");
        verify_generation_snapshot(&mut tx,site,snapshot).await?;
        if let Some(source)=shared_site.filter(|id|*id>site){
            source_raw=Some(sqlx::query_scalar::<_,String>("SELECT config FROM op_sites WHERE id=$1 FOR SHARE").bind(source).fetch_one(&mut *tx).await?);
        }
        let representative_config=source_raw.map(|raw|serde_json::from_str::<Config>(&raw)).transpose()?;
        if let Some(source)=&representative_config{
            ensure!(crate::engine::compatible(&expected,source),"representative configuration changed");
        }
        let window=i64::try_from(expected.interval.saturating_mul(3).saturating_add(expected.timeout)).unwrap_or(i64::MAX);
        ensure!(window>0,"invalid alert evidence window");
        Ok(Self{tx,db:db.clone(),certification:inserted.rows.clone(),recorded_raw:std::collections::BTreeMap::new(),batch_inputs:samples.to_vec(),inserted,site:site.into(),config:expected,observer_epoch:process_alert_observer_epoch().into(),decision_at,window,poisoned:false,representative_config,receipt_audit:Vec::new(),automatic_history:None,automatic_start:None,
            #[cfg(test)] explicit_fixture:false,
            #[cfg(test)] pause_after_record:None,#[cfg(test)] pause_before_finalize:None})
    }

    // Bind the complete unmodified old monitor event list before any
    // observation is consumed. The finalizer independently checks the same
    // list, preventing a generated notification from dropping old history.
    #[allow(dead_code)]
    fn bind_automatic_history(&mut self,events:&[Event])->Result<()>{
        self.bind_automatic_from(&ALERT_MONITOR_START,events)
    }
    fn bind_automatic_from(&mut self,slot:&std::sync::OnceLock<AlertMonitorStart>,events:&[Event])->Result<()>{
        ensure!(!self.poisoned,"alert evidence transaction poisoned");
        // Binding is itself a required part of the controlled transaction.
        // Even an empty/public-only/duplicate cycle may not commit after an
        // unsuccessful startup or history binding.
        self.poisoned=true;
        let result=(||{
            #[cfg(test)]
            ensure!(!self.explicit_fixture,"cannot mix automatic and explicit fixture modes");
            ensure!(self.automatic_history.is_none()&&self.automatic_start.is_none()&&self.inserted.rows.len()==self.certification.len()&&self.recorded_raw.is_empty()&&self.receipt_audit.is_empty(),"automatic monitor history must bind once before observations");
            let marker=slot.get().ok_or_else(||anyhow!("alert monitor startup not initialized"))?;
            ensure!(marker.epoch==self.observer_epoch,"alert monitor startup epoch mismatch");
            let mut transitions=std::collections::BTreeSet::new();
            for event in events{
                ensure!(event.site_id==self.site,"automatic monitor history site mismatch");
                if matches!(event.kind.as_str(),"origin_down"|"origin_up"){
                    ensure!(!event.from_origin.is_empty()&&transitions.insert((event.from_origin.as_str(),event.kind.as_str())),"ambiguous original monitor transition");
                }
            }
            self.automatic_start=Some(marker.clone());
            self.automatic_history=Some(events.to_vec());
            Ok(())
        })();
        if result.is_ok(){self.poisoned=false;}
        result
    }
    #[cfg(test)]
    fn bind_automatic_history_for_test(&mut self,events:&[Event],marker:&AlertMonitorStart)->Result<()>{
        let slot=std::sync::OnceLock::new();
        slot.set(marker.clone()).unwrap();
        self.bind_automatic_from(&slot,events)
    }
    #[allow(dead_code)]
    async fn observe_automatic(&mut self,origin:&str,expected:&OriginAlertState,sample:&Sample,shared:Option<&AlertSourceStamp>)->Result<Option<AlertEvidence>>{
        ensure!(!self.poisoned,"alert evidence transaction poisoned");
        let Some(marker)=self.automatic_start.clone() else{
            self.poisoned=true;return Err(anyhow!("alert monitor startup not bound"))
        };
        self.observe_with_decision(origin,expected,sample,shared,AlertDecision::Automatic{marker:&marker,at:None}).await
    }
    #[cfg(test)]
    async fn observe_and_settle(&mut self,origin:&str,expected:&OriginAlertState,sample:&Sample,shared:Option<&AlertSourceStamp>,action:AlertEvidenceAction)->Result<Option<AlertEvidence>>{
        ensure!(!self.poisoned,"alert evidence transaction poisoned");
        if self.automatic_history.is_some()||self.automatic_start.is_some(){
            self.poisoned=true;return Err(anyhow!("cannot mix automatic and explicit fixture modes"))
        }
        self.explicit_fixture=true;
        self.observe_with_decision(origin,expected,sample,shared,AlertDecision::Explicit(action)).await
    }
    async fn observe_with_decision(&mut self,origin:&str,expected:&OriginAlertState,sample:&Sample,shared:Option<&AlertSourceStamp>,decision:AlertDecision<'_>)->Result<Option<AlertEvidence>>{
        ensure!(!self.poisoned,"alert evidence transaction poisoned");
        // Poison before any awaited write. Cancellation drops the future
        // without executing its tail; only a completely successful call
        // may make this owned transaction committable again.
        self.poisoned=true;
        let result=self.observe_inner(origin,expected,sample,shared,decision).await;
        if result.is_ok(){self.poisoned=false;}
        result
    }

    async fn certify_group(&mut self,origin:&str,expected:&OriginAlertState,observed:&Sample)->Result<Option<AlertSourceStamp>>{
        ensure!(self.representative_config.is_none(),"shared cycle cannot produce local group certificate");
        let group=self.config.origins.iter().find(|g|g.id==origin).ok_or_else(||anyhow!("unknown aggregate group"))?;
        let member_ids=group.members.iter().map(|m|m.id.clone()).collect::<Vec<_>>();
        let rows=self.batch_inputs.iter().filter(|(id,_)|member_ids.contains(id)).cloned().collect::<Vec<_>>();
        if !crate::engine::matches_alert_group_sample(origin,&member_ids,&rows,group.min_healthy,observed){return Ok(None)}
        let digest=alert_sample_digest(observed)?;
        let Some(actual)=self.certification.get(&(origin.into(),observed.ts)) else{return Ok(None)};
        ensure!(*actual==digest,"aggregate receipt digest mismatch");
        let mut members=Vec::new();
        for (id,sample) in &rows{
            if !(0..=self.window).contains(&self.decision_at.saturating_sub(sample.ts)){return Ok(None)}
            let digest=alert_sample_digest(sample)?;
            let Some(actual)=self.certification.get(&(id.clone(),sample.ts)) else{return Ok(None)};
            ensure!(*actual==digest,"member receipt digest mismatch");
            let state=read_origin_alert_state(&mut self.tx,&self.site,id).await?.ok_or_else(||anyhow!("aggregate member generation missing"))?;
            // A member may already have been consumed in this transaction.
            // An equal stamp must be that exact raw member; an older member
            // cannot certify a new aggregate just because its historical
            // row happened to be absent from op_checks.
            if let Some(prior)=read_alert_evidence(&mut self.tx,&self.site,id).await?{
                ensure!(prior.incarnation==state.incarnation,"aggregate member evidence generation changed");
                if prior.observed_ts>sample.ts{return Ok(None)}
                if prior.observed_ts==sample.ts{
                    // Retention can remove an old op_checks row while its
                    // evidence stamp survives. A new physical INSERT RETURNING
                    // alone does not make that historical stamp new evidence.
                    if self.recorded_raw.get(&(id.clone(),sample.ts))!=Some(&prior.source){return Ok(None)}
                    ensure!(prior.direct&&prior.source.kind==AlertSourceKind::RawDirect&&prior.source.ts==sample.ts&&prior.source.digest==digest,"aggregate member durable stamp mismatch");
                }
            }
            members.push(AlertMemberStamp{origin:id.clone(),incarnation:state.incarnation,ts:sample.ts,digest});
        }
        members.sort_by(|a,b|a.origin.cmp(&b.origin));
        let stamp=AlertSourceStamp{site:self.site.clone(),origin:origin.into(),incarnation:expected.incarnation.clone(),ts:observed.ts,digest,kind:AlertSourceKind::CertifiedAggregate,members};
        stamp.validate()?;
        Ok(Some(stamp))
    }

    fn choose_automatic_action(&self,origin:&str,expected:&OriginAlertState,sample:&Sample,evidence:&AlertEvidence,marker:&AlertMonitorStart,at:std::time::Instant)->Result<AlertEvidenceAction>{
        ensure!(marker.epoch==self.observer_epoch&&evidence.observer_epoch==self.observer_epoch,"alert monitor startup epoch mismatch");
        let history=self.automatic_history.as_ref().ok_or_else(||anyhow!("automatic monitor history not bound"))?;
        let allowed=origin_lifecycle_allowed(self.config.provider,crate::features::enabled("public_monitor"));
        let recovery=sample.ok&&u32::from(evidence.successes as u16)>=self.config.recovery_count;
        let failed=!sample.ok&&sample.eligible&&u32::from(evidence.fails as u16)>=self.config.failure_count;
        let kind=if recovery{
            match expected.state{
                0=>return Ok(AlertEvidenceAction::ClearUnknown),
                2 if !allowed=>return Ok(AlertEvidenceAction::ClearKnownSilent),
                2=>"origin_up",
                _=>return Ok(AlertEvidenceAction::Hold),
            }
        }else if failed&&allowed&&(expected.state==0||expected.state==1)&&!marker.grace_active(&self.config,at)?{
            "origin_down"
        }else{return Ok(AlertEvidenceAction::Hold)};
        // Reuse the exact old monitor transition when present. Otherwise the
        // receipt audit creates one new history row only if truly enqueued.
        let mut matching=history.iter().filter(|e|e.site_id==self.site&&e.from_origin==origin&&e.kind==kind);
        let event=if let Some(event)=matching.next(){
            ensure!(matching.next().is_none(),"ambiguous original monitor transition");
            event.clone()
        }else{
            let name=self.config.origins.iter().flat_map(|g|std::iter::once(g).chain(g.members.iter()))
                .find(|o|o.id==origin).ok_or_else(||anyhow!("automatic alert origin missing"))?.name.as_str();
            Event::new(&self.site,kind,format!("{}：{}",name,if kind=="origin_down"{"故障"}else{"健康"})).transition(origin,"","")
        };
        Ok(if kind=="origin_down"{AlertEvidenceAction::Down(event)}else{AlertEvidenceAction::Up(event)})
    }

    async fn observe_inner(&mut self,origin:&str,expected:&OriginAlertState,sample:&Sample,shared:Option<&AlertSourceStamp>,decision:AlertDecision<'_>)->Result<Option<AlertEvidence>>{
        // Do not accept caller-supplied thresholds or startup dates in the
        // ordinary automatic path. Its bound marker/history must be valid
        // even when this exact sample ultimately produces no new evidence.
        match &decision{
            AlertDecision::Automatic{marker,..}=>ensure!(marker.epoch==self.observer_epoch&&self.automatic_start.as_ref()==Some(*marker)&&self.automatic_history.is_some(),"automatic alert lifecycle not initialized"),
            #[cfg(test)]
            AlertDecision::Explicit(_)=>{},
        }
        if !(0..=self.window).contains(&self.decision_at.saturating_sub(sample.ts)){
            self.inserted.rows.remove(&(origin.into(),sample.ts));
            return Ok(None);
        }
        if let Some(stamp)=shared{
            // Only an ordinary configured one-level representative may be
            // consumed. A source cannot itself be a sharing consumer. Hold its
            // parent share lock through verification and destination commit.
            ensure!(self.config.representative==stamp.site&&stamp.site!=self.site,"unbound representative evidence");
            let source=self.representative_config.as_ref().ok_or_else(||anyhow!("representative lock was not established"))?;
            ensure!(crate::engine::compatible(&self.config,source),"representative configuration changed");
            // Match the same group/member target correspondence used by
            // shared_rows; managed_origins alone misses some group samples.
            ensure!(representative_alert_mapping(&self.config,source,origin,&stamp.origin),"representative origin/group mapping changed");
        }
        let grouped=self.config.origin_mode.grouped()&&self.config.origins.iter().any(|g|g.id==origin);
        let aggregate=if let Some(stamp)=shared{
            ensure!(grouped==(stamp.kind==AlertSourceKind::CertifiedAggregate),"representative source kind does not match destination role");
            if grouped{
                let source=self.representative_config.as_ref().ok_or_else(||anyhow!("representative lock missing"))?;
                let group=source.origins.iter().find(|g|g.id==stamp.origin).ok_or_else(||anyhow!("representative group missing"))?;
                let mut ids=group.members.iter().map(|m|m.id.as_str()).collect::<Vec<_>>();ids.sort_unstable();
                ensure!(ids==stamp.members.iter().map(|m|m.origin.as_str()).collect::<Vec<_>>(),"representative group membership changed");
                if stamp.members.iter().any(|m|!(0..=self.window).contains(&self.decision_at.saturating_sub(m.ts))){self.inserted.rows.remove(&(origin.into(),sample.ts));return Ok(None)}
            }
            None
        }else if grouped{
            let Some(stamp)=self.certify_group(origin,expected,sample).await? else{
                self.inserted.rows.remove(&(origin.into(),sample.ts));return Ok(None)
            };
            Some(stamp)
        }else{
            ensure!(self.representative_config.is_none(),"shared cycle lacks raw member provenance");
            None
        };
        let evidence=record_alert_observation(&mut self.tx,&self.site,origin,expected,sample,&self.inserted,&self.observer_epoch,shared,aggregate.as_ref(),self.window).await?;
        // Consume once, even if the sample was stale. The map never leaves
        // this transaction and cannot be reused by another observer.
        self.inserted.rows.remove(&(origin.into(),sample.ts));
        let Some(evidence)=evidence else{return Ok(None)};
        if evidence.direct&&evidence.source.kind==AlertSourceKind::RawDirect{
            ensure!(self.recorded_raw.insert((origin.into(),sample.ts),evidence.source.clone()).is_none(),"raw member record duplicated in one transaction");
        }
        // Deterministic cancellation fixture: it signals only AFTER the
        // real evidence SQL write; production has no pause or hook.
        #[cfg(test)]
        if let Some((recorded,resume))=&self.pause_after_record{
            recorded.notify_one();
            resume.notified().await;
        }
        let action=match decision{
            AlertDecision::Automatic{marker,at}=>self.choose_automatic_action(origin,expected,sample,&evidence,marker,at.unwrap_or_else(std::time::Instant::now))?,
            #[cfg(test)]
            AlertDecision::Explicit(action)=>action,
        };
        let (state,down)=match action{
            AlertEvidenceAction::Hold=>return Ok(Some(evidence)),
            AlertEvidenceAction::ClearUnknown=>{
                ensure!(expected.state==0&&sample.ok&&u32::from(evidence.successes as u16)>=self.config.recovery_count,"invalid clear alert evidence");
                (1,None)
            },
            AlertEvidenceAction::ClearKnownSilent=>{
                ensure!(expected.state==2&&sample.ok&&u32::from(evidence.successes as u16)>=self.config.recovery_count&&!origin_lifecycle_allowed(self.config.provider,crate::features::enabled("public_monitor")),"invalid suppressed origin recovery");
                (1,None)
            },
            AlertEvidenceAction::Down(event)=>{
                ensure!((expected.state==0||expected.state==1)&&!sample.ok&&sample.eligible&&u32::from(evidence.fails as u16)>=self.config.failure_count&&event.kind=="origin_down"&&event.site_id==self.site&&event.from_origin==origin,"invalid down alert evidence");
                let receipts=crate::notifications::enqueue_inserted_event_ids(&mut self.tx,&self.site,&[event.clone()]).await?;
                if !receipts.iter().any(|id|id==&event.id){return Ok(Some(evidence));}
                ensure!(compare_replace_origin_alert_state(&mut self.tx,&self.site,origin,expected,&expected.incarnation,2,Some(&event.id)).await?,"alert receipt CAS changed");
                self.receipt_audit.push(event);
                return Ok(Some(evidence));
            },
            AlertEvidenceAction::Up(event)=>{
                ensure!(expected.state==2&&sample.ok&&u32::from(evidence.successes as u16)>=self.config.recovery_count&&event.kind=="origin_up"&&event.site_id==self.site&&event.from_origin==origin,"invalid recovery alert evidence");
                let receipts=crate::notifications::enqueue_inserted_event_ids(&mut self.tx,&self.site,&[event.clone()]).await?;
                if receipts.iter().any(|id|id==&event.id){self.receipt_audit.push(event);}
                (1,None)
            }
        };
        ensure!(compare_replace_origin_alert_state(&mut self.tx,&self.site,origin,expected,&expected.incarnation,state,down).await?,"alert receipt CAS changed");
        Ok(Some(evidence))
    }

    // New health path finalizer, still not called by production engine.
    // Consumes the controlled transaction, so cancellation/error cannot
    // leave a caller holding a partially committed health cycle.
    #[allow(dead_code)]
    async fn finish_health_commit(mut self,rt:&Runtime,events:&[Event])->Result<()>{
        ensure!(!self.poisoned,"alert evidence transaction poisoned");
        // The default is the production automatic contract, including in
        // test builds. Only an actual call to the old test-only explicit
        // observer can select the narrow legacy fixture path.
        #[cfg(test)]
        let explicit_fixture=self.explicit_fixture;
        #[cfg(not(test))]
        let explicit_fixture=false;
        if !explicit_fixture{
            let marker=self.automatic_start.as_ref().ok_or_else(||anyhow!("automatic monitor startup was not bound"))?;
            let history=self.automatic_history.as_ref().ok_or_else(||anyhow!("automatic monitor history was not bound"))?;
            ensure!(marker.epoch==self.observer_epoch,"automatic monitor startup epoch mismatch");
            ensure!(serde_json::to_value(history)?==serde_json::to_value(events)?, "automatic monitor history changed before finalization");
        }else{
            ensure!(self.automatic_history.is_none()&&self.automatic_start.is_none(),"cannot mix automatic and explicit fixture modes");
        }
        // Public samples retain the existing separate lifecycle. All actual
        // inserted nonpublic sample receipts must have been examined before
        // suppressing only origin notification candidates in the new path.
        ensure!(self.inserted.rows.keys().all(|(origin,_)|origin=="@public"),"unexamined origin sample receipt");
        write_monitor_runtime(&mut self.tx,&self.site,rt).await?;
        let mut history=events.to_vec();
        for audit in self.receipt_audit{
            if let Some(old)=history.iter().find(|e|e.id==audit.id){
                ensure!(serde_json::to_value(old)?==serde_json::to_value(&audit)?,"lifecycle audit event differs from monitor event");
            }else{history.push(audit);}
        }
        insert_monitor_events(&mut self.tx,&history).await?;
        let other:Vec<_>=events.iter().filter(|e|!matches!(e.kind.as_str(),"origin_down"|"origin_up")).cloned().collect();
        if !other.is_empty(){crate::notifications::enqueue(&mut self.tx,&self.site,&other).await?;}
        #[cfg(test)]
        if let Some((prepared,resume))=&self.pause_before_finalize{
            prepared.notify_one();
            resume.notified().await;
        }
        // All SQL before this point is still rollback-safe. Acquire the
        // advisory cache guard before the durable commit so no await follows
        // an acknowledged successful commit. A canceled or ambiguous commit
        // invalidates this cache, but is NOT claimed to have rolled back DB.
        let schedule=self.db.schedules.lock().await;
        let outcome=HealthScheduleCommit{schedule,acknowledged:false};
        self.tx.commit().await?;
        outcome.complete(&self.site,rt);
        Ok(())
    }

    // Raw commit is only for isolated storage tests. Production health
    // must go through finish_health_commit and its receipt/history gate.
    #[cfg(test)]
    async fn commit(self)->Result<()>{
        ensure!(!self.poisoned,"alert evidence transaction poisoned");
        self.tx.commit().await?;
        Ok(())
    }
    #[allow(dead_code)]
    async fn rollback(self)->Result<()>{self.tx.rollback().await?;Ok(())}
}

#[cfg(test)]
#[test]
fn alert_startup_marker_is_once_monotonic_and_bounded(){
    let slot=std::sync::OnceLock::new();
    let start=std::time::Instant::now();
    let marker=install_alert_monitor_start(&slot,"fixture-first",start);
    let mut cfg=crate::tests::config();cfg.interval=5;cfg.timeout=2;cfg.failure_count=2;
    assert!(marker.grace_active(&cfg,start+Duration::from_secs(11)).unwrap());
    assert!(!marker.grace_active(&cfg,start+Duration::from_secs(12)).unwrap());
    let same=install_alert_monitor_start(&slot,"must-not-replace",start+Duration::from_secs(10));
    assert_eq!(same.epoch,"fixture-first");assert_eq!(same.started,start);
    cfg.interval=3600;cfg.failure_count=20;cfg.timeout=30;
    assert!(same.grace_active(&cfg,start+Duration::from_secs(59)).unwrap());
    assert!(!same.grace_active(&cfg,start+Duration::from_secs(60)).unwrap());
}

#[cfg(test)]
async fn automatic_fixture_step(db:&Db,site:&str,origin:&str,marker:&AlertMonitorStart,at:std::time::Instant,ts:i64,ok:bool,eligible:bool,history:&[Event])->AlertEvidence{
    let snapshot=fixture_incarnation_snapshot(db,site).await;
    let sample=Sample{ts,ok,eligible,..Sample::default()};
    let mut batch=AlertEvidenceTransaction::begin_with_source(db,site,&snapshot,&[(origin.into(),sample.clone())],ts,None).await.unwrap();
    batch.bind_automatic_history_for_test(history,marker).unwrap();
    let evidence=batch.observe_with_decision(origin,&snapshot.states[origin],&sample,None,AlertDecision::Automatic{marker,at:Some(at)}).await.unwrap().unwrap();
    batch.finish_health_commit(&Runtime{last_cycle:ts,..Runtime::default()},history).await.unwrap();
    evidence
}
#[cfg(test)]
async fn automatic_fixture_state(db:&Db,site:&str,origin:&str)->OriginAlertState{
    let mut tx=db.pool.begin().await.unwrap();
    let state=read_origin_alert_state(&mut tx,site,origin).await.unwrap().unwrap();
    tx.rollback().await.unwrap();state
}
#[cfg(test)]
async fn automatic_fixture_outbox_count(db:&Db,event:&Event)->i64{
    sqlx::query_scalar("SELECT count(*) FROM op_notification_outbox WHERE event_id=$1").bind(&event.id).fetch_one(&db.pool).await.unwrap()
}
#[cfg(test)]
#[tokio::test]
async fn automatic_alert_decision_uses_fresh_persisted_streak_and_original_history(){
    let db=test_db().await;assert!(crate::features::enabled("notifications"));
    let mut cfg=crate::tests::config();cfg.interval=5;cfg.timeout=2;cfg.failure_count=2;cfg.recovery_count=2;
    let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down","origin_up","public_down"]}).to_string()).execute(&db.pool).await.unwrap();
    let start=std::time::Instant::now();let marker=AlertMonitorStart{epoch:process_alert_observer_epoch().into(),started:start};
    let first=automatic_fixture_step(&db,&site,&origin,&marker,start+Duration::from_secs(1),100,false,true,&[]).await;
    assert_eq!(first.fails,1);
    let transient=Event::new(&site,"origin_down","old monitor startup transition").transition(&origin,"","");
    let ordinary=Event::new(&site,"public_down","ordinary monitor history");
    let second=automatic_fixture_step(&db,&site,&origin,&marker,start+Duration::from_secs(2),101,false,true,&[transient.clone(),ordinary.clone()]).await;
    assert_eq!(second.fails,2);assert_eq!(automatic_fixture_state(&db,&site,&origin).await.state,0);
    assert_eq!(automatic_fixture_outbox_count(&db,&transient).await,0);
    assert_eq!(automatic_fixture_outbox_count(&db,&ordinary).await,1);
    let recovered=Event::new(&site,"origin_up","old monitor startup recovery").transition(&origin,"","");
    let first_good=automatic_fixture_step(&db,&site,&origin,&marker,start+Duration::from_secs(3),102,true,false,&[]).await;
    assert_eq!(first_good.successes,1);assert_eq!(automatic_fixture_state(&db,&site,&origin).await.state,0);
    let good=automatic_fixture_step(&db,&site,&origin,&marker,start+Duration::from_secs(4),103,true,false,&[recovered.clone()]).await;
    assert_eq!(good.successes,2);assert_eq!(automatic_fixture_state(&db,&site,&origin).await.state,1);
    assert_eq!(automatic_fixture_outbox_count(&db,&recovered).await,0);
    let failure=automatic_fixture_step(&db,&site,&origin,&marker,start+Duration::from_secs(13),104,false,true,&[]).await;
    assert_eq!(failure.fails,1);assert_eq!(automatic_fixture_state(&db,&site,&origin).await.state,1);
    let sustained=Event::new(&site,"origin_down","old monitor true failure").transition(&origin,"","");
    let failed=automatic_fixture_step(&db,&site,&origin,&marker,start+Duration::from_secs(14),105,false,true,&[sustained.clone()]).await;
    assert_eq!(failed.fails,2);
    let opened=automatic_fixture_state(&db,&site,&origin).await;assert_eq!(opened.state,2);assert_eq!(opened.down_event_id.as_deref(),Some(sustained.id.as_str()));
    assert_eq!(automatic_fixture_outbox_count(&db,&sustained).await,1);
    let repeated=automatic_fixture_step(&db,&site,&origin,&marker,start+Duration::from_secs(15),106,false,true,&[]).await;
    assert_eq!(repeated.fails,3);assert_eq!(automatic_fixture_state(&db,&site,&origin).await,opened);
    let down_count:i64=sqlx::query_scalar("SELECT count(*) FROM op_notification_outbox WHERE kind='origin_down'").fetch_one(&db.pool).await.unwrap();assert_eq!(down_count,1);
    automatic_fixture_step(&db,&site,&origin,&marker,start+Duration::from_secs(16),107,true,false,&[]).await;
    assert_eq!(automatic_fixture_state(&db,&site,&origin).await.state,2);
    automatic_fixture_step(&db,&site,&origin,&marker,start+Duration::from_secs(17),108,true,false,&[]).await;
    let clear=automatic_fixture_state(&db,&site,&origin).await;assert_eq!((clear.state,clear.down_event_id),(1,None));
    let up_count:i64=sqlx::query_scalar("SELECT count(*) FROM op_notification_outbox WHERE kind='origin_up'").fetch_one(&db.pool).await.unwrap();assert_eq!(up_count,1);
    let up_audit:i64=sqlx::query_scalar("SELECT count(*) FROM op_events e JOIN op_notification_outbox n ON n.event_id=e.id WHERE e.site_id=$1 AND e.kind='origin_up'").bind(&site).fetch_one(&db.pool).await.unwrap();assert_eq!(up_audit,1);
    for event in [&transient,&ordinary,&recovered,&sustained]{
        let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_events WHERE id=$1").bind(&event.id).fetch_one(&db.pool).await.unwrap();assert_eq!(n,1);
    }
}

#[cfg(test)]
#[tokio::test]
async fn automatic_open_incident_recovers_during_grace_and_history_mismatch_rolls_back(){
    let db=test_db().await;assert!(crate::features::enabled("notifications"));
    let mut cfg=crate::tests::config();cfg.failure_count=1;cfg.recovery_count=1;
    let site=crate::model::id();let origins=[cfg.origins[0].id.clone(),cfg.origins[1].id.clone()];
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down","origin_up"]}).to_string()).execute(&db.pool).await.unwrap();
    // Establish genuine committed Open incidents in this isolated fixture.
    // A fresh local grace marker below models startup policy, not a process restart.
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let samples=origins.iter().map(|origin|(origin.clone(),Sample{ts:201,ok:false,eligible:true,..Sample::default()})).collect::<Vec<_>>();
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&samples,201,None).await.unwrap();
    let mut prior_events=Vec::new();
    for (origin,sample) in &samples{
        let event=Event::new(&site,"origin_down","fixture previously reported incident").transition(origin,"","");
        batch.observe_and_settle(origin,&snapshot.states[origin],sample,None,AlertEvidenceAction::Down(event.clone())).await.unwrap().unwrap();
        prior_events.push(event);
    }
    batch.finish_health_commit(&Runtime::default(),&prior_events).await.unwrap();
    let start=std::time::Instant::now();let marker=AlertMonitorStart{epoch:process_alert_observer_epoch().into(),started:start};
    for event in &prior_events{assert_eq!(automatic_fixture_outbox_count(&db,event).await,1);}
    automatic_fixture_step(&db,&site,&origins[0],&marker,start+Duration::from_secs(1),202,false,true,&[]).await;
    assert_eq!(automatic_fixture_state(&db,&site,&origins[0]).await.state,2);
    let up=Event::new(&site,"origin_up","genuine recovery during grace").transition(&origins[0],"","");
    automatic_fixture_step(&db,&site,&origins[0],&marker,start+Duration::from_secs(2),203,true,false,&[up.clone()]).await;
    assert_eq!(automatic_fixture_outbox_count(&db,&up).await,1);
    assert_eq!(automatic_fixture_state(&db,&site,&origins[0]).await.state,1);
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down"]}).to_string()).execute(&db.pool).await.unwrap();
    let filtered=Event::new(&site,"origin_up","genuine filtered recovery").transition(&origins[1],"","");
    automatic_fixture_step(&db,&site,&origins[1],&marker,start+Duration::from_secs(3),204,true,false,&[filtered.clone()]).await;
    assert_eq!(automatic_fixture_outbox_count(&db,&filtered).await,0);
    let cleared=automatic_fixture_state(&db,&site,&origins[1]).await;assert_eq!((cleared.state,cleared.down_event_id),(1,None));
    let original=Event::new(&site,"origin_down","ordinary new failure").transition(&origins[0],"","");
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let before=automatic_fixture_state(&db,&site,&origins[0]).await;
    let sample=Sample{ts:205,ok:false,eligible:true,..Sample::default()};
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origins[0].clone(),sample.clone())],205,None).await.unwrap();
    batch.bind_automatic_history_for_test(&[original.clone()],&marker).unwrap();
    batch.observe_with_decision(&origins[0],&snapshot.states[&origins[0]],&sample,None,AlertDecision::Automatic{marker:&marker,at:Some(start+Duration::from_secs(60))}).await.unwrap().unwrap();
    assert!(batch.finish_health_commit(&Runtime::default(),&[]).await.is_err());
    assert_eq!(automatic_fixture_state(&db,&site,&origins[0]).await,before);
    assert_eq!(automatic_fixture_outbox_count(&db,&original).await,0);
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=205").bind(&site).bind(&origins[0]).fetch_one(&db.pool).await.unwrap();assert_eq!(n,0);
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_events WHERE id=$1").bind(&original.id).fetch_one(&db.pool).await.unwrap();assert_eq!(n,0);
}

#[cfg(test)]
#[tokio::test]
async fn automatic_startup_binding_is_required_for_empty_public_duplicate_and_rejected_history(){
    let db=test_db().await;
    let cfg=crate::tests::config();let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    let marker=AlertMonitorStart{epoch:process_alert_observer_epoch().into(),started:std::time::Instant::now()};
    let valid=std::sync::OnceLock::new();valid.set(marker.clone()).unwrap();
    let missing=std::sync::OnceLock::<AlertMonitorStart>::new();
    let invalid=std::sync::OnceLock::new();invalid.set(AlertMonitorStart{epoch:"fixture-wrong-epoch".into(),started:marker.started}).unwrap();

    // This real isolated check/evidence is retained as a duplicate control.
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let duplicate=Sample{ts:300,ok:false,eligible:true,..Sample::default()};
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origin.clone(),duplicate.clone())],300,None).await.unwrap();
    let baseline=batch.observe_and_settle(&origin,&snapshot.states[&origin],&duplicate,None,AlertEvidenceAction::Hold).await.unwrap().unwrap();
    batch.finish_health_commit(&Runtime::default(),&[]).await.unwrap();
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let state=snapshot.states[&origin].clone();

    let mut empty=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[],301,None).await.unwrap();
    assert!(empty.bind_automatic_from(&missing,&[]).is_err());assert!(empty.poisoned);
    assert!(empty.finish_health_commit(&Runtime::default(),&[]).await.is_err());
    let public=Sample{ts:301,ok:true,..Sample::default()};
    let batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[("@public".into(),public)],301,None).await.unwrap();
    // No automatic call at all: default finalizer still refuses absent binding.
    assert!(batch.finish_health_commit(&Runtime::default(),&[]).await.unwrap_err().to_string().contains("startup was not bound"));
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origin.clone(),duplicate.clone())],301,None).await.unwrap();
    assert!(batch.inserted.rows.is_empty());
    assert!(batch.observe_automatic(&origin,&state,&duplicate,None).await.is_err());assert!(batch.poisoned);
    assert!(batch.finish_health_commit(&Runtime::default(),&[]).await.is_err());

    let another=Event::new("fixture-other-site","origin_down","wrong site").transition(&origin,"","");
    let down1=Event::new(&site,"origin_down","old transition one").transition(&origin,"","");
    let down2=Event::new(&site,"origin_down","old transition two").transition(&origin,"","");
    for (slot,history,repeat) in [
        (&invalid,Vec::new(),false),
        (&valid,vec![another],false),
        (&valid,vec![down1,down2],false),
        (&valid,Vec::new(),true),
    ]{
        // Failure must roll back an actual newly inserted ordinary check,
        // even before any observation or notification was processed.
        let fresh=Sample{ts:302,ok:true,..Sample::default()};
        let mut rejected=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origin.clone(),fresh)],302,None).await.unwrap();
        assert_eq!(rejected.inserted.rows.len(),1);
        if repeat{rejected.bind_automatic_from(slot,&history).unwrap();}
        assert!(rejected.bind_automatic_from(slot,&history).is_err());assert!(rejected.poisoned);
        assert!(rejected.finish_health_commit(&Runtime::default(),&history).await.is_err());
    }
    let fresh=Sample{ts:303,ok:false,eligible:true,..Sample::default()};
    let mut rejected=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origin.clone(),fresh.clone())],303,None).await.unwrap();
    rejected.bind_automatic_from(&valid,&[]).unwrap();
    let wrong=invalid.get().unwrap();
    assert!(rejected.observe_with_decision(&origin,&state,&fresh,None,AlertDecision::Automatic{marker:wrong,at:Some(marker.started)}).await.is_err());assert!(rejected.poisoned);
    assert!(rejected.finish_health_commit(&Runtime::default(),&[]).await.is_err());
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap(),Some(baseline));
    assert_eq!(read_origin_alert_state(&mut tx,&site,&origin).await.unwrap(),Some(state));
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks WHERE site_id=$1").bind(&site).fetch_one(&mut *tx).await.unwrap();assert_eq!(n,1);
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_events WHERE site_id=$1").bind(&site).fetch_one(&mut *tx).await.unwrap();assert_eq!(n,0);
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_notification_outbox").fetch_one(&mut *tx).await.unwrap();assert_eq!(n,0);
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn automatic_bound_empty_public_and_duplicate_batches_commit_without_false_rejection(){
    let _features=crate::features::read_guard().await;
    let db=test_db().await;assert!(crate::features::enabled("notifications"));
    let cfg=crate::tests::config();let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down","public_down"]}).to_string()).execute(&db.pool).await.unwrap();
    let marker=AlertMonitorStart{epoch:process_alert_observer_epoch().into(),started:std::time::Instant::now()};
    let slot=std::sync::OnceLock::new();slot.set(marker.clone()).unwrap();
    // Create an ordinary committed observation to exercise genuine duplicate RETURNING=0.
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let duplicate=Sample{ts:499,ok:false,eligible:true,..Sample::default()};
    let mut seed=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origin.clone(),duplicate.clone())],499,None).await.unwrap();
    let evidence=seed.observe_and_settle(&origin,&snapshot.states[&origin],&duplicate,None,AlertEvidenceAction::Hold).await.unwrap().unwrap();
    seed.finish_health_commit(&Runtime::default(),&[]).await.unwrap();

    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let mut empty=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[],500,None).await.unwrap();
    empty.bind_automatic_from(&slot,&[]).unwrap();
    assert!(empty.inserted.rows.is_empty());
    empty.finish_health_commit(&Runtime{last_cycle:500,..Runtime::default()},&[]).await.unwrap();
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let public_sample=Sample{ts:501,ok:false,eligible:true,..Sample::default()};
    let public=Event::new(&site,"public_down","ordinary public-only history");
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[("@public".into(),public_sample)],501,None).await.unwrap();
    batch.bind_automatic_from(&slot,&[public.clone()]).unwrap();
    assert_eq!(batch.inserted.rows.len(),1);
    batch.finish_health_commit(&Runtime{last_cycle:501,..Runtime::default()},&[public.clone()]).await.unwrap();
    assert_eq!(automatic_fixture_outbox_count(&db,&public).await,1);

    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let old_transition=Event::new(&site,"origin_down","ordinary duplicate observation history").transition(&origin,"","");
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origin.clone(),duplicate.clone())],502,None).await.unwrap();
    batch.bind_automatic_from(&slot,&[old_transition.clone()]).unwrap();
    assert!(batch.inserted.rows.is_empty());
    // The ordinary production-shaped observer, not the explicit fixture mode.
    assert!(batch.observe_automatic(&origin,&snapshot.states[&origin],&duplicate,None).await.unwrap().is_none());
    assert!(!batch.explicit_fixture);
    batch.finish_health_commit(&Runtime{last_cycle:502,..Runtime::default()},&[old_transition.clone()]).await.unwrap();
    assert_eq!(automatic_fixture_outbox_count(&db,&old_transition).await,0);
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap(),Some(evidence));
    assert_eq!(read_origin_alert_state(&mut tx,&site,&origin).await.unwrap(),Some(snapshot.states[&origin].clone()));
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks WHERE site_id=$1").bind(&site).fetch_one(&mut *tx).await.unwrap();assert_eq!(n,2);
    let raw:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&site).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(serde_json::from_str::<Runtime>(&raw).unwrap().last_cycle,502);
    for event in [&public,&old_transition]{
        let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_events WHERE id=$1").bind(&event.id).fetch_one(&mut *tx).await.unwrap();assert_eq!(n,1);
    }
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn automatic_and_explicit_fixture_modes_reject_both_mixing_orders(){
    let _features=crate::features::read_guard().await;
    let db=test_db().await;assert!(crate::features::enabled("notifications"));
    let mut cfg=crate::tests::config();cfg.failure_count=1;
    let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down"]}).to_string()).execute(&db.pool).await.unwrap();
    let marker=AlertMonitorStart{epoch:process_alert_observer_epoch().into(),started:std::time::Instant::now()};
    let slot=std::sync::OnceLock::new();slot.set(marker).unwrap();
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let prior=snapshot.states[&origin].clone();
    let first=Sample{ts:601,ok:false,eligible:true,..Sample::default()};
    let mut automatic=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origin.clone(),first.clone())],601,None).await.unwrap();
    automatic.bind_automatic_from(&slot,&[]).unwrap();
    assert!(automatic.observe_and_settle(&origin,&prior,&first,None,AlertEvidenceAction::Hold).await.is_err());
    assert!(automatic.poisoned);assert!(!automatic.explicit_fixture);
    assert!(automatic.finish_health_commit(&Runtime::default(),&[]).await.is_err());

    let second=Sample{ts:602,ok:false,eligible:true,..Sample::default()};
    let event=Event::new(&site,"origin_down","explicit fixture true receipt before rejected mixing").transition(&origin,"","");
    let mut explicit=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origin.clone(),second.clone())],602,None).await.unwrap();
    assert!(explicit.observe_and_settle(&origin,&prior,&second,None,AlertEvidenceAction::Down(event.clone())).await.unwrap().is_some());
    assert!(explicit.explicit_fixture);assert_eq!(explicit.receipt_audit.len(),1);
    let queued:i64=sqlx::query_scalar("SELECT count(*) FROM op_notification_outbox WHERE event_id=$1").bind(&event.id).fetch_one(&mut *explicit.tx).await.unwrap();assert_eq!(queued,1);
    assert!(explicit.bind_automatic_from(&slot,&[event.clone()]).is_err());assert!(explicit.poisoned);
    assert!(explicit.finish_health_commit(&Runtime::default(),&[event.clone()]).await.is_err());
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap().is_none());
    assert_eq!(read_origin_alert_state(&mut tx,&site,&origin).await.unwrap(),Some(prior));
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks WHERE site_id=$1").bind(&site).fetch_one(&mut *tx).await.unwrap();assert_eq!(n,0);
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_events WHERE site_id=$1").bind(&site).fetch_one(&mut *tx).await.unwrap();assert_eq!(n,0);
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_notification_outbox WHERE event_id=$1").bind(&event.id).fetch_one(&mut *tx).await.unwrap();assert_eq!(n,0);
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn automatic_standalone_public_gate_preserves_public_receipts_and_silently_clears_old_origin(){
    assert!(origin_lifecycle_allowed(Provider::Standalone,false));
    assert!(!origin_lifecycle_allowed(Provider::Standalone,true));
    assert!(origin_lifecycle_allowed(Provider::Edgeone,true));
    // Use the existing normal CI feature set; never change global switches.
    let _features=crate::features::read_guard().await;
    assert!(crate::features::enabled("public_monitor")&&crate::features::enabled("notifications"));
    let db=test_db().await;let mut cfg=crate::tests::config();
    cfg.provider=Provider::Standalone;cfg.mode=Mode::Monitor;cfg.zone_id.clear();
    cfg.public_url=format!("https://{}/",cfg.domain);cfg.origins.truncate(1);
    cfg.origins[0].target=cfg.domain.clone();cfg.origins[0].health_url=cfg.public_url.clone();
    cfg.failure_count=1;cfg.recovery_count=1;
    cfg.validate(&Credentials::default()).unwrap();
    let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down","origin_up","public_down","public_up"]}).to_string()).execute(&db.pool).await.unwrap();
    let marker=AlertMonitorStart{epoch:process_alert_observer_epoch().into(),started:std::time::Instant::now()};
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let sample=Sample{ts:401,ok:false,eligible:true,..Sample::default()};
    let original=Event::new(&site,"public_down","ordinary standalone public failure");
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origin.clone(),sample.clone()),("@public".into(),sample.clone())],401,None).await.unwrap();
    batch.bind_automatic_history_for_test(&[original.clone()],&marker).unwrap();
    let evidence=batch.observe_with_decision(&origin,&snapshot.states[&origin],&sample,None,AlertDecision::Automatic{marker:&marker,at:Some(marker.started+Duration::from_secs(60))}).await.unwrap().unwrap();
    assert_eq!(evidence.fails,1);
    batch.finish_health_commit(&Runtime::default(),&[original.clone()]).await.unwrap();
    assert_eq!(automatic_fixture_state(&db,&site,&origin).await.state,0);
    assert_eq!(automatic_fixture_outbox_count(&db,&original).await,1);
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM op_notification_outbox WHERE kind='origin_down'").fetch_one(&db.pool).await.unwrap();assert_eq!(count,0);

    // An actual prior isolated receipt models an incident opened before the
    // origin notifier was suppressed. Do not toggle the product feature.
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let second=Sample{ts:402,ok:false,eligible:true,..Sample::default()};
    let historical=Event::new(&site,"origin_down","fixture prior origin receipt").transition(&origin,"","");
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origin.clone(),second.clone())],402,None).await.unwrap();
    batch.observe_and_settle(&origin,&snapshot.states[&origin],&second,None,AlertEvidenceAction::Down(historical.clone())).await.unwrap().unwrap();
    batch.finish_health_commit(&Runtime::default(),&[historical.clone()]).await.unwrap();
    assert_eq!(automatic_fixture_outbox_count(&db,&historical).await,1);
    assert_eq!(automatic_fixture_state(&db,&site,&origin).await.state,2);
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let healthy=Sample{ts:403,ok:true,..Sample::default()};
    let public_up=Event::new(&site,"public_up","ordinary standalone public recovery");
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&[(origin.clone(),healthy.clone()),("@public".into(),healthy.clone())],403,None).await.unwrap();
    batch.bind_automatic_history_for_test(&[public_up.clone()],&marker).unwrap();
    batch.observe_with_decision(&origin,&snapshot.states[&origin],&healthy,None,AlertDecision::Automatic{marker:&marker,at:Some(marker.started+Duration::from_secs(1))}).await.unwrap().unwrap();
    batch.finish_health_commit(&Runtime::default(),&[public_up.clone()]).await.unwrap();
    let cleared=automatic_fixture_state(&db,&site,&origin).await;assert_eq!((cleared.state,cleared.down_event_id),(1,None));
    assert_eq!(automatic_fixture_outbox_count(&db,&public_up).await,1);
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM op_notification_outbox WHERE kind='origin_up'").fetch_one(&db.pool).await.unwrap();assert_eq!(count,0);
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks WHERE site_id=$1 AND origin_id='@public'").bind(&site).fetch_one(&db.pool).await.unwrap();assert_eq!(count,2);
}

#[cfg(test)]
#[tokio::test]
async fn certified_group_receipts_survive_member_consumption_and_reopen_without_recounting_old_members(){
    let url=test_url().await;
    let db=Db::connect(&url).await.unwrap();
    let mut cfg=crate::tests::config();
    let mut group=cfg.origins[0].clone();
    group.id=crate::model::id();
    group.members=vec![cfg.origins[0].clone(),cfg.origins[1].clone()];
    group.min_healthy=1;
    cfg.origin_mode=OriginMode::LocalGroup;
    cfg.origins=vec![group.clone()];
    let site=crate::model::id();
    db.create(&Site{id:site.clone(),config:cfg.clone(),runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let at=crate::model::now();
    let members=group.members.iter().enumerate().map(|(i,m)|(m.id.clone(),Sample{ts:at-2+i as i64,ok:false,eligible:true,latency:5+i as i64,status_code:503,detail:format!("ordinary synthetic member {i}"),..Sample::default()})).collect::<Vec<_>>();
    let observed=crate::engine::aggregate_group(&members.iter().map(|(_,s)|s.clone()).collect::<Vec<_>>(),group.min_healthy);
    assert!(!observed.ok&&observed.eligible);
    let mut rows=members.clone();rows.push((group.id.clone(),observed.clone()));
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&rows,observed.ts,None).await.unwrap();
    for (id,sample) in &members{
        let raw=batch.observe_and_settle(id,&snapshot.states[id],sample,None,AlertEvidenceAction::Hold).await.unwrap().unwrap();
        assert_eq!(raw.source.kind,AlertSourceKind::RawDirect);
        assert!(raw.source.members.is_empty());
        assert!(!batch.inserted.rows.contains_key(&(id.clone(),sample.ts)));
        assert_eq!(batch.certification.get(&(id.clone(),sample.ts)),Some(&alert_sample_digest(sample).unwrap()));
    }
    let group_evidence=batch.observe_and_settle(&group.id,&snapshot.states[&group.id],&observed,None,AlertEvidenceAction::Hold).await.unwrap().unwrap();
    assert_eq!(group_evidence.source.kind,AlertSourceKind::CertifiedAggregate);
    assert_eq!(group_evidence.fails,1);
    assert!(group_evidence.direct);
    assert_eq!(group_evidence.source.members.len(),members.len());
    for member in &group_evidence.source.members{
        let sample=&members.iter().find(|(id,_)|id==&member.origin).unwrap().1;
        assert_eq!((member.ts,&member.incarnation),(sample.ts,&snapshot.states[&member.origin].incarnation));
        assert_eq!(member.digest,alert_sample_digest(sample).unwrap());
    }
    batch.finish_health_commit(&Runtime::default(),&[]).await.unwrap();
    db.pool.close().await;
    let db=Db::connect(&url).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_alert_evidence(&mut tx,&site,&group.id).await.unwrap(),Some(group_evidence.clone()));
    tx.rollback().await.unwrap();

    // The original monitor history may include a newer aggregate clock,
    // even when every member insert conflicts. It is not new alert evidence.
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let later=Sample{ts:observed.ts+1,..observed.clone()};
    let mut rows=members.clone();rows.push((group.id.clone(),later.clone()));
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&rows,later.ts,None).await.unwrap();
    for (id,sample) in &members{
        assert!(batch.observe_and_settle(id,&snapshot.states[id],sample,None,AlertEvidenceAction::Hold).await.unwrap().is_none());
        assert!(!batch.certification.contains_key(&(id.clone(),sample.ts)));
    }
    assert!(batch.observe_and_settle(&group.id,&snapshot.states[&group.id],&later,None,AlertEvidenceAction::Hold).await.unwrap().is_none());
    batch.finish_health_commit(&Runtime::default(),&[]).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_alert_evidence(&mut tx,&site,&group.id).await.unwrap(),Some(group_evidence.clone()));
    let history:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks WHERE site_id=$1 AND origin_id=$2").bind(&site).bind(&group.id).fetch_one(&mut *tx).await.unwrap();assert_eq!(history,2);
    tx.rollback().await.unwrap();

    // A normal compatible representative uses a distinct destination group
    // identity but carries the producer's complete committed certificate.
    let mut dest_cfg=cfg.clone();
    dest_cfg.domain="fixture-follower.example.com".into();
    dest_cfg.representative=site.clone();
    dest_cfg.origins[0].id=crate::model::id();
    for m in &mut dest_cfg.origins[0].members{m.id=crate::model::id();}
    let dest=crate::model::id();let dest_origin=dest_cfg.origins[0].id.clone();
    assert!(crate::engine::compatible(&dest_cfg,&cfg));
    db.create(&Site{id:dest.clone(),config:dest_cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    let snapshot=fixture_incarnation_snapshot(&db,&dest).await;
    let rows=[(dest_origin.clone(),observed.clone())];
    let mut raw=group_evidence.source.clone();raw.kind=AlertSourceKind::RawDirect;raw.members.clear();
    let mut rejected=AlertEvidenceTransaction::begin_with_source(&db,&dest,&snapshot,&rows,later.ts,Some(&site)).await.unwrap();
    assert!(rejected.observe_and_settle(&dest_origin,&snapshot.states[&dest_origin],&observed,Some(&raw),AlertEvidenceAction::Hold).await.is_err());
    rejected.rollback().await.unwrap();
    let mut mismatch=group_evidence.source.clone();mismatch.members[0].digest[0]^=1;
    let mut rejected=AlertEvidenceTransaction::begin_with_source(&db,&dest,&snapshot,&rows,later.ts,Some(&site)).await.unwrap();
    assert!(rejected.observe_and_settle(&dest_origin,&snapshot.states[&dest_origin],&observed,Some(&mismatch),AlertEvidenceAction::Hold).await.is_err());
    rejected.rollback().await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_alert_evidence(&mut tx,&dest,&dest_origin).await.unwrap().is_none());
    let history:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks WHERE site_id=$1").bind(&dest).fetch_one(&mut *tx).await.unwrap();assert_eq!(history,0);
    tx.rollback().await.unwrap();
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&dest,&snapshot,&rows,later.ts,Some(&site)).await.unwrap();
    let consumed=batch.observe_and_settle(&dest_origin,&snapshot.states[&dest_origin],&observed,Some(&group_evidence.source),AlertEvidenceAction::Hold).await.unwrap().unwrap();
    assert!(!consumed.direct);
    assert_eq!(consumed.source,group_evidence.source);
    batch.finish_health_commit(&Runtime::default(),&[]).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_alert_evidence(&mut tx,&dest,&dest_origin).await.unwrap(),Some(consumed));
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn aggregate_group_retained_member_evidence_is_not_a_new_record_on_history_reinsert(){
    let db=test_db().await;
    let database:String=sqlx::query_scalar("SELECT current_database()").fetch_one(&db.pool).await.unwrap();
    assert!(database.starts_with("op_test_"));
    let mut cfg=crate::tests::config();
    let mut group=cfg.origins[0].clone();
    group.id=crate::model::id();
    group.members=vec![cfg.origins[0].clone(),cfg.origins[1].clone()];
    group.min_healthy=1;cfg.origin_mode=OriginMode::LocalGroup;cfg.origins=vec![group.clone()];
    let site=crate::model::id();
    db.create(&Site{id:site.clone(),config:cfg.clone(),runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    let member_sample=|index:usize,ts:i64| (group.members[index].id.clone(),Sample{ts,ok:false,eligible:true,latency:5,status_code:503,detail:format!("fixture ordinary member {index}"),..Sample::default()});
    let old=vec![member_sample(0,100),member_sample(1,101)];
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&old,102,None).await.unwrap();
    for (id,sample) in &old{
        assert!(batch.observe_and_settle(id,&snapshot.states[id],sample,None,AlertEvidenceAction::Hold).await.unwrap().is_some());
        assert!(batch.recorded_raw.contains_key(&(id.clone(),sample.ts)));
    }
    batch.finish_health_commit(&Runtime::default(),&[]).await.unwrap();
    // Only this isolated fixture's two exact historical check rows are
    // removed to model ordinary history retention, not its durable evidence.
    for (id,sample) in &old{
        let removed=sqlx::query("DELETE FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=$3").bind(&site).bind(id).bind(sample.ts).execute(&db.pool).await.unwrap();
        assert_eq!(removed.rows_affected(),1);
    }
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_alert_evidence(&mut tx,&site,&group.id).await.unwrap().is_none());
    let previous=old.iter().map(|(id,_)|id).collect::<Vec<_>>();
    for id in previous{assert!(read_alert_evidence(&mut tx,&site,id).await.unwrap().is_some());}
    tx.rollback().await.unwrap();
    for (round,rows,aggregate_ts) in [(0,old.clone(),103),(1,vec![member_sample(0,104),old[1].clone()],105),(2,vec![member_sample(0,106),member_sample(1,107)],108)]{
        if round==1{
            let removed=sqlx::query("DELETE FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=$3").bind(&site).bind(&old[1].0).bind(old[1].1.ts).execute(&db.pool).await.unwrap();
            assert_eq!(removed.rows_affected(),1);
        }
        let snapshot=fixture_incarnation_snapshot(&db,&site).await;
        let observed=Sample{ts:aggregate_ts,..crate::engine::aggregate_group(&rows.iter().map(|(_,s)|s.clone()).collect::<Vec<_>>(),group.min_healthy)};
        let mut inputs=rows.clone();inputs.push((group.id.clone(),observed.clone()));
        let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&inputs,aggregate_ts,None).await.unwrap();
        for (index,(id,sample)) in rows.iter().enumerate(){
            assert!(batch.certification.contains_key(&(id.clone(),sample.ts)),"fixture requires actual RETURNING, including old rows after retention");
            let expected_new=round==2||(round==1&&index==0);
            assert_eq!(batch.observe_and_settle(id,&snapshot.states[id],sample,None,AlertEvidenceAction::Hold).await.unwrap().is_some(),expected_new);
            assert_eq!(batch.recorded_raw.contains_key(&(id.clone(),sample.ts)),expected_new);
        }
        let result=batch.observe_and_settle(&group.id,&snapshot.states[&group.id],&observed,None,AlertEvidenceAction::Hold).await.unwrap();
        assert_eq!(result.is_some(),round==2);
        if let Some(result)=result{assert_eq!(result.fails,1);assert_eq!(result.source.kind,AlertSourceKind::CertifiedAggregate);}
        batch.finish_health_commit(&Runtime::default(),&[]).await.unwrap();
        let mut tx=db.pool.begin().await.unwrap();
        let evidence=read_alert_evidence(&mut tx,&site,&group.id).await.unwrap();
        assert_eq!(evidence.is_some(),round==2);
        if let Some(evidence)=evidence{assert_eq!(evidence.fails,1);}
        tx.rollback().await.unwrap();
    }
    let mut tx=db.pool.begin().await.unwrap();
    let old_group=read_origin_alert_state(&mut tx,&site,&group.id).await.unwrap().unwrap();
    tx.rollback().await.unwrap();
    cfg.origins[0].min_healthy=2;
    db.update(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    let snapshot=fixture_incarnation_snapshot(&db,&site).await;
    assert_ne!(snapshot.states[&group.id].incarnation,old_group.incarnation);
    let same=vec![member_sample(0,106),member_sample(1,107)];
    for (id,sample) in &same{
        let removed=sqlx::query("DELETE FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=$3").bind(&site).bind(id).bind(sample.ts).execute(&db.pool).await.unwrap();
        assert_eq!(removed.rows_affected(),1);
    }
    let observed=Sample{ts:109,..crate::engine::aggregate_group(&same.iter().map(|(_,s)|s.clone()).collect::<Vec<_>>(),2)};
    let mut inputs=same.clone();inputs.push((group.id.clone(),observed.clone()));
    let mut batch=AlertEvidenceTransaction::begin_with_source(&db,&site,&snapshot,&inputs,109,None).await.unwrap();
    for (id,sample) in &same{
        assert!(batch.certification.contains_key(&(id.clone(),sample.ts)));
        assert!(batch.observe_and_settle(id,&snapshot.states[id],sample,None,AlertEvidenceAction::Hold).await.unwrap().is_none());
        assert!(!batch.recorded_raw.contains_key(&(id.clone(),sample.ts)));
    }
    assert!(batch.observe_and_settle(&group.id,&snapshot.states[&group.id],&observed,None,AlertEvidenceAction::Hold).await.unwrap().is_none());
    batch.finish_health_commit(&Runtime::default(),&[]).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_alert_evidence(&mut tx,&site,&group.id).await.unwrap().is_none());
    let history:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks WHERE site_id=$1 AND origin_id=$2").bind(&site).bind(&group.id).fetch_one(&mut *tx).await.unwrap();assert_eq!(history,4);
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn controlled_alert_evidence_receipts_are_consumed_poisoned_and_fresh(){
    let db=test_db().await;
    let cfg=crate::tests::config();
    let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg.clone(),runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let created=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();assert_eq!((created.state,created.revision,created.down_event_id),(0,0,None));
    let state=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();
    tx.commit().await.unwrap();
    let raw_config:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    let raw_runtime:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();

    let first=Sample{ts:101,ok:false,eligible:true,..Sample::default()};
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),first.clone())],101).await.unwrap();
    assert_eq!(batch.observe_and_settle(&origin,&state,&first,None,AlertEvidenceAction::Hold).await.unwrap().unwrap().fails,1);
    assert!(batch.observe_and_settle(&origin,&state,&first,None,AlertEvidenceAction::Hold).await.unwrap().is_none());
    batch.rollback().await.unwrap(); // consumed batch cannot cross rollback
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap().is_none());tx.rollback().await.unwrap();

    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),first.clone())],101).await.unwrap();
    assert_eq!(batch.observe_and_settle(&origin,&state,&first,None,AlertEvidenceAction::Hold).await.unwrap().unwrap().fails,1);
    batch.commit().await.unwrap();

    let changed=Sample{detail:"different contents at same timestamp".into(),..first.clone()};
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),changed.clone())],101).await.unwrap();
    assert!(batch.observe_and_settle(&origin,&state,&changed,None,AlertEvidenceAction::Hold).await.unwrap().is_none());
    batch.commit().await.unwrap();

    let second=Sample{ts:102,..first.clone()};
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),second.clone())],102).await.unwrap();
    assert_eq!(batch.observe_and_settle(&origin,&state,&second,None,AlertEvidenceAction::Hold).await.unwrap().unwrap().fails,2);
    batch.commit().await.unwrap();

    let gap=103+i64::try_from(cfg.interval*3+cfg.timeout).unwrap();
    let late=Sample{ts:gap,..first.clone()};
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),late.clone())],gap).await.unwrap();
    assert_eq!(batch.observe_and_settle(&origin,&state,&late,None,AlertEvidenceAction::Hold).await.unwrap().unwrap().fails,1);
    batch.commit().await.unwrap();

    let suppressed=Sample{ts:gap+1,eligible:false,..first.clone()};
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),suppressed.clone())],gap+1).await.unwrap();
    let e=batch.observe_and_settle(&origin,&state,&suppressed,None,AlertEvidenceAction::Hold).await.unwrap().unwrap();
    assert_eq!((e.fails,e.successes),(0,0));batch.commit().await.unwrap();

    let inserted=Sample{ts:gap+2,..first.clone()};
    let altered=Sample{detail:"digest mismatch".into(),..inserted.clone()};
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),inserted)],gap+2).await.unwrap();
    assert!(batch.observe_and_settle(&origin,&state,&altered,None,AlertEvidenceAction::Hold).await.is_err());
    assert!(batch.commit().await.is_err());
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=$3)").bind(&site).bind(&origin).bind(gap+2).fetch_one(&db.pool).await.unwrap();
    assert!(!exists);
}

#[cfg(test)]
#[tokio::test]
async fn controlled_alert_receipt_cas_commit_and_poisoned_rollback(){
    let db=test_db().await;
    assert!(crate::features::enabled("notifications"));
    let mut cfg=crate::tests::config();cfg.failure_count=1;cfg.recovery_count=1;
    let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    let raw_config:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    let raw_runtime:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down"]}).to_string()).execute(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let created=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();assert_eq!((created.state,created.revision,created.down_event_id),(0,0,None));
    sqlx::query("UPDATE op_origin_alert_state SET revision=$1 WHERE site_id=$2 AND origin_id=$3").bind(i64::MAX).bind(&site).bind(&origin).execute(&mut *tx).await.unwrap();
    let expired=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();
    tx.commit().await.unwrap();

    let sample=Sample{ts:201,ok:false,eligible:true,..Sample::default()};
    let event=Event::new(&site,"origin_down","controlled synthetic").transition(&origin,"","");
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),sample.clone())],201).await.unwrap();
    assert!(batch.observe_and_settle(&origin,&expired,&sample,None,AlertEvidenceAction::Down(event.clone())).await.is_err());
    assert!(batch.commit().await.is_err());
    let queued:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&event.id).fetch_one(&db.pool).await.unwrap();
    assert!(!queued);
    let sample_exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=201)").bind(&site).bind(&origin).fetch_one(&db.pool).await.unwrap();
    assert!(!sample_exists);
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap().is_none());
    assert_eq!(read_origin_alert_state(&mut tx,&site,&origin).await.unwrap(),Some(expired));
    sqlx::query("UPDATE op_origin_alert_state SET revision=0 WHERE site_id=$1 AND origin_id=$2").bind(&site).bind(&origin).execute(&mut *tx).await.unwrap();
    let state=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();
    tx.commit().await.unwrap();

    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),sample.clone())],201).await.unwrap();
    let evidence=batch.observe_and_settle(&origin,&state,&sample,None,AlertEvidenceAction::Down(event.clone())).await.unwrap().unwrap();
    batch.commit().await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap(),Some(evidence));
    let opened=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();
    assert_eq!(opened.state,2);assert_eq!(opened.down_event_id.as_deref(),Some(event.id.as_str()));
    let queued:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&event.id).fetch_one(&mut *tx).await.unwrap();
    assert!(queued);tx.rollback().await.unwrap();

    let recovery=Sample{ts:202,ok:true,..Sample::default()};
    let up=Event::new(&site,"origin_up","filtered controlled recovery").transition(&origin,"","");
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),recovery.clone())],202).await.unwrap();
    batch.observe_and_settle(&origin,&opened,&recovery,None,AlertEvidenceAction::Up(up.clone())).await.unwrap().unwrap();
    batch.commit().await.unwrap();
    let queued:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&up.id).fetch_one(&db.pool).await.unwrap();
    assert!(!queued);
    let mut tx=db.pool.begin().await.unwrap();
    let clear=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();
    assert_eq!(clear.state,1);
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn controlled_alert_cancel_after_evidence_write_poison_rolls_back(){
    let db=test_db().await;
    let cfg=crate::tests::config();
    let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    let raw_config:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    let raw_runtime:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let created=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();assert_eq!((created.state,created.revision,created.down_event_id),(0,0,None));
    let state=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();
    tx.commit().await.unwrap();

    let sample=Sample{ts:301,ok:false,eligible:true,..Sample::default()};
    let recorded=Arc::new(tokio::sync::Notify::new());
    let resume=Arc::new(tokio::sync::Notify::new());
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),sample.clone())],301).await.unwrap();
    batch.pause_after_record=Some((recorded.clone(),resume));
    {
        let operation=batch.observe_and_settle(&origin,&state,&sample,None,AlertEvidenceAction::Hold);
        tokio::pin!(operation);
        tokio::select!{
            _=recorded.notified()=>{},
            result=&mut operation=>panic!("observation finished before cancellation fixture: {:?}",result),
            _=tokio::time::sleep(Duration::from_secs(5))=>panic!("evidence fixture did not reach post-write pause"),
        }
        // Drop the pending operation only after its SQL confirmation signal.
    }
    assert!(batch.poisoned);
    assert!(batch.observe_and_settle(&origin,&state,&sample,None,AlertEvidenceAction::Hold).await.is_err());
    assert!(batch.commit().await.is_err());
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=301)").bind(&site).bind(&origin).fetch_one(&db.pool).await.unwrap();
    assert!(!exists);
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap().is_none());
    assert_eq!(read_origin_alert_state(&mut tx,&site,&origin).await.unwrap(),Some(state));
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn controlled_retirement_max_revision_rolls_back_old_evidence_and_parent(){
    let db=test_db().await;
    let site="fixture-retire-overflow";let origin="fixture-origin";
    sqlx::query("INSERT INTO op_sites VALUES($1,$1,'{}','{}','{}',100)").bind(site).execute(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert!(insert_origin_alert_state(&mut tx,site,origin,"original-generation").await.unwrap());
    tx.commit().await.unwrap();

    let sample=Sample{ts:401,ok:false,eligible:true,..Sample::default()};
    let mut tx=db.pool.begin().await.unwrap();
    let inserted=insert_alert_sample_receipts(&mut tx,site,&[(origin.into(),sample.clone())]).await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(site).fetch_one(&mut *tx).await.unwrap();
    let old=read_origin_alert_state(&mut tx,site,origin).await.unwrap().unwrap();
    let evidence=record_alert_evidence(&mut tx,site,origin,&old,&sample,&inserted,"fixture-boot",None,60).await.unwrap().unwrap();
    sqlx::query("UPDATE op_origin_alert_state SET revision=$1 WHERE site_id=$2 AND origin_id=$3").bind(i64::MAX).bind(site).bind(origin).execute(&mut *tx).await.unwrap();
    let exhausted=read_origin_alert_state(&mut tx,site,origin).await.unwrap().unwrap();
    tx.commit().await.unwrap();

    let mut tx=db.pool.begin().await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(site).fetch_one(&mut *tx).await.unwrap();
    // Synthetic parent change must also roll back; the nested retirement has
    // already attempted exact old evidence DELETE before the max-revision
    // invariant rejects the incarnation CAS.
    sqlx::query("UPDATE op_sites SET runtime='fixture-must-rollback' WHERE id=$1").bind(site).execute(&mut *tx).await.unwrap();
    let result=retire_alert_evidence_then_replace(tx,site,origin,&exhausted,"new-generation").await;
    match result{Err(e)=>assert!(e.to_string().contains("invalid origin alert revision")),Ok(_)=>panic!("retirement unexpectedly committed")}
    // No parent transaction is returned on failure; impossible to continue it.
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_alert_evidence(&mut tx,site,origin).await.unwrap(),Some(evidence));
    assert_eq!(read_origin_alert_state(&mut tx,site,origin).await.unwrap(),Some(exhausted));
    let runtime:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(site).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(runtime,"{}");
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn controlled_health_finalizer_atomically_preserves_monitor_history_and_alerts(){
    let db=test_db().await;
    assert!(crate::features::enabled("notifications"));
    let mut cfg=crate::tests::config();cfg.failure_count=1;cfg.recovery_count=1;
    let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down","public_down"]}).to_string()).execute(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let created=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();assert_eq!((created.state,created.revision,created.down_event_id),(0,0,None));
    let state=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();tx.commit().await.unwrap();
    let raw_config:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    let raw_runtime:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    let sample=Sample{ts:501,ok:false,eligible:true,..Sample::default()};
    let down=Event::new(&site,"origin_down","synthetic monitor transition").transition(&origin,"","");
    let ordinary=Event::new(&site,"public_down","synthetic public monitor");
    let rt=Runtime{last_cycle:501,..Runtime::default()};
    let initial_epoch=db.schedules.lock().await.epoch;
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),sample.clone())],501).await.unwrap();
    let evidence=batch.observe_and_settle(&origin,&state,&sample,None,AlertEvidenceAction::Down(down.clone())).await.unwrap().unwrap();
    batch.finish_health_commit(&rt,&[down.clone(),ordinary.clone()]).await.unwrap();
    assert_eq!(db.schedules.lock().await.epoch,initial_epoch.wrapping_add(1));
    let saved_runtime:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    assert_eq!(saved_runtime,serde_json::to_string(&rt).unwrap());
    for event in [&down,&ordinary]{
        let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_events WHERE id=$1").bind(&event.id).fetch_one(&db.pool).await.unwrap();
        assert_eq!(n,1);
        let queued:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&event.id).fetch_one(&db.pool).await.unwrap();
        assert!(queued);
    }
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap(),Some(evidence.clone()));
    let opened=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();
    assert_eq!(opened.down_event_id.as_deref(),Some(down.id.as_str()));tx.rollback().await.unwrap();
    let sample_exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=501)").bind(&site).bind(&origin).fetch_one(&db.pool).await.unwrap();
    assert!(sample_exists);

    // An unexamined receipt cannot silently suppress the original monitor
    // history or ordinary notification. The entire prepared cycle rolls back.
    let next=Sample{ts:502,..sample.clone()};
    let extra=Event::new(&site,"public_down","must roll back");
    let new_rt=Runtime{last_cycle:502,..Runtime::default()};
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&saved_runtime,&[(origin.clone(),next)],502).await.unwrap();
    let marker=AlertMonitorStart{epoch:process_alert_observer_epoch().into(),started:std::time::Instant::now()};
    batch.bind_automatic_history_for_test(&[extra.clone()],&marker).unwrap();
    assert!(batch.finish_health_commit(&new_rt,&[extra.clone()]).await.unwrap_err().to_string().contains("unexamined origin sample receipt"));
    assert_eq!(db.schedules.lock().await.epoch,initial_epoch.wrapping_add(1));
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_events WHERE id=$1)").bind(&extra.id).fetch_one(&db.pool).await.unwrap();assert!(!exists);
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&extra.id).fetch_one(&db.pool).await.unwrap();assert!(!exists);
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=502)").bind(&site).bind(&origin).fetch_one(&db.pool).await.unwrap();assert!(!exists);
    let raw:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();assert_eq!(raw,saved_runtime);
    let mut tx=db.pool.begin().await.unwrap();assert_eq!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap(),Some(evidence));assert_eq!(read_origin_alert_state(&mut tx,&site,&origin).await.unwrap(),Some(opened.clone()));tx.rollback().await.unwrap();
    let recovery=Sample{ts:503,ok:true,..Sample::default()};
    let up=Event::new(&site,"origin_up","synthetic filtered recovery").transition(&origin,"","");
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&saved_runtime,&[(origin.clone(),recovery.clone())],503).await.unwrap();
    batch.observe_and_settle(&origin,&opened,&recovery,None,AlertEvidenceAction::Up(up.clone())).await.unwrap().unwrap();
    let recovery_rt=Runtime{last_cycle:503,..Runtime::default()};
    batch.finish_health_commit(&recovery_rt,&[up.clone()]).await.unwrap();
    let h:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_events WHERE id=$1)").bind(&up.id).fetch_one(&db.pool).await.unwrap();assert!(h);
    let q:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&up.id).fetch_one(&db.pool).await.unwrap();assert!(!q);
    let mut tx=db.pool.begin().await.unwrap();let clear=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();assert_eq!(clear.state,1);tx.rollback().await.unwrap();
    let again=Sample{ts:504,ok:false,eligible:true,..Sample::default()};
    let new_down=Event::new(&site,"origin_down","synthetic alert without prior transition").transition(&origin,"","");
    let raw=serde_json::to_string(&recovery_rt).unwrap();
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw,&[(origin.clone(),again.clone())],504).await.unwrap();
    batch.observe_and_settle(&origin,&clear,&again,None,AlertEvidenceAction::Down(new_down.clone())).await.unwrap().unwrap();
    batch.finish_health_commit(&Runtime{last_cycle:504,..Runtime::default()},&[]).await.unwrap();
    let h:i64=sqlx::query_scalar("SELECT count(*) FROM op_events WHERE id=$1").bind(&new_down.id).fetch_one(&db.pool).await.unwrap();assert_eq!(h,1);
    let q:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&new_down.id).fetch_one(&db.pool).await.unwrap();assert!(q);
    // The existing outbox is keyed by event_id, independent of recipient count.
    // Verify exactly one actual record per accepted event and none for the
    // filtered recovery or rejected cycle before a second enabled recovery.
    for (event,expected_count) in [(&down,1i64),(&ordinary,1),(&new_down,1),(&up,0),(&extra,0)]{
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM op_notification_outbox WHERE event_id=$1").bind(&event.id).fetch_one(&db.pool).await.unwrap();assert_eq!(count,expected_count);
    }
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down","origin_up","public_down"]}).to_string()).execute(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();let reopened=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();assert_eq!(reopened.state,2);assert_eq!(reopened.down_event_id.as_deref(),Some(new_down.id.as_str()));tx.rollback().await.unwrap();
    let raw_runtime:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    let sample=Sample{ts:505,ok:true,..Sample::default()};
    let recovery=Event::new(&site,"origin_up","synthetic enabled recovery").transition(&origin,"","");
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),sample.clone())],505).await.unwrap();
    batch.observe_and_settle(&origin,&reopened,&sample,None,AlertEvidenceAction::Up(recovery.clone())).await.unwrap().unwrap();
    batch.finish_health_commit(&Runtime{last_cycle:505,..Runtime::default()},&[recovery.clone()]).await.unwrap();
    let h:i64=sqlx::query_scalar("SELECT count(*) FROM op_events WHERE id=$1").bind(&recovery.id).fetch_one(&db.pool).await.unwrap();assert_eq!(h,1);
    let q:i64=sqlx::query_scalar("SELECT count(*) FROM op_notification_outbox WHERE event_id=$1").bind(&recovery.id).fetch_one(&db.pool).await.unwrap();assert_eq!(q,1);
    let mut tx=db.pool.begin().await.unwrap();let cleared=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();assert_eq!(cleared.state,1);assert!(cleared.down_event_id.is_none());tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn controlled_health_finalizer_history_failure_rolls_back_real_receipt_and_runtime(){
    let db=test_db().await;
    assert!(crate::features::enabled("notifications"));
    let mut cfg=crate::tests::config();cfg.failure_count=1;
    let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down","public_down"]}).to_string()).execute(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let created=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();assert_eq!((created.state,created.revision,created.down_event_id),(0,0,None));
    let original=read_origin_alert_state(&mut tx,&site,&origin).await.unwrap().unwrap();
    tx.commit().await.unwrap();
    let raw_config:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    let raw_runtime:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    let sample=Sample{ts:601,ok:false,eligible:true,..Sample::default()};
    let down=Event::new(&site,"origin_down","synthetic actual receipt").transition(&origin,"","");
    let duplicate=Event::new(&site,"public_down","synthetic duplicate history key");
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),sample.clone())],601).await.unwrap();
    assert!(batch.observe_and_settle(&origin,&original,&sample,None,AlertEvidenceAction::Down(down.clone())).await.unwrap().is_some());
    // The original history INSERT remains strict: duplicate key is a plain
    // synthetic transaction failure AFTER real receipt/CAS/evidence and
    // runtime write. Nothing from this cycle may survive.
    let rt=Runtime{last_cycle:601,..Runtime::default()};
    assert!(batch.finish_health_commit(&rt,&[down.clone(),duplicate.clone(),duplicate.clone()]).await.is_err());
    for event in [&down,&duplicate]{
        let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_events WHERE id=$1)").bind(&event.id).fetch_one(&db.pool).await.unwrap();
        assert!(!exists);
        let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&event.id).fetch_one(&db.pool).await.unwrap();
        assert!(!exists);
    }
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=601)").bind(&site).bind(&origin).fetch_one(&db.pool).await.unwrap();
    assert!(!exists);
    let runtime:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    assert_eq!(runtime,raw_runtime);
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap().is_none());
    assert_eq!(read_origin_alert_state(&mut tx,&site,&origin).await.unwrap(),Some(original));
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn controlled_health_finalizer_cancel_and_audit_mismatch_preserve_old_state(){
    let db=test_db().await;
    assert!(crate::features::enabled("notifications"));
    let mut cfg=crate::tests::config();cfg.failure_count=1;
    let site=crate::model::id();let origin=cfg.origins[0].id.clone();
    db.create(&Site{id:site.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1").bind(serde_json::json!({"enabled":true,"event_types":["origin_down","public_down"]}).to_string()).execute(&db.pool).await.unwrap();
    let raw_config:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    let raw_runtime:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&site).fetch_one(&db.pool).await.unwrap();
    let initial=prepare_generation_snapshot(&db,&site,&raw_config,&raw_runtime).await.unwrap();
    let state=initial.states[&origin].clone();let epoch=db.schedules.lock().await.epoch;
    let sample=Sample{ts:701,ok:false,eligible:true,..Sample::default()};
    let down=Event::new(&site,"origin_down","original value").transition(&origin,"","");
    let mut mismatch=down.clone();mismatch.message="different value".into();
    let rt=Runtime{last_cycle:701,..Runtime::default()};
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),sample.clone())],701).await.unwrap();
    assert!(batch.observe_and_settle(&origin,&state,&sample,None,AlertEvidenceAction::Down(down.clone())).await.unwrap().is_some());
    assert!(batch.finish_health_commit(&rt,&[mismatch]).await.is_err());
    assert_eq!(db.schedules.lock().await.epoch,epoch);
    let mut batch=AlertEvidenceTransaction::begin(&db,&site,&raw_config,&raw_runtime,&[(origin.clone(),sample.clone())],701).await.unwrap();
    assert!(batch.observe_and_settle(&origin,&state,&sample,None,AlertEvidenceAction::Down(down.clone())).await.unwrap().is_some());
    let ordinary=Event::new(&site,"public_down","ordinary eligible");
    let prepared=Arc::new(tokio::sync::Notify::new());let resume=Arc::new(tokio::sync::Notify::new());
    batch.pause_before_finalize=Some((prepared.clone(),resume));
    {
        let events=[down.clone(),ordinary.clone()];
        let operation=batch.finish_health_commit(&rt,&events);
        tokio::pin!(operation);
        tokio::select!{
            _=prepared.notified()=>{},
            result=&mut operation=>panic!("finalizer finished before cancellation: {:?}",result),
            _=tokio::time::sleep(Duration::from_secs(5))=>panic!("finalizer did not reach precommit pause"),
        }
        // All SQL has completed, but durable commit has NOT begun.
    }
    assert_eq!(db.schedules.lock().await.epoch,epoch);
    for event in [&down,&ordinary]{
        let h:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_events WHERE id=$1)").bind(&event.id).fetch_one(&db.pool).await.unwrap();assert!(!h);
        let q:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&event.id).fetch_one(&db.pool).await.unwrap();assert!(!q);
    }
    let actual=prepare_generation_snapshot(&db,&site,&raw_config,&raw_runtime).await.unwrap();
    assert_eq!(actual.states,initial.states);
    let mut tx=db.pool.begin().await.unwrap();assert!(read_alert_evidence(&mut tx,&site,&origin).await.unwrap().is_none());tx.rollback().await.unwrap();
    let check:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=701)").bind(&site).bind(&origin).fetch_one(&db.pool).await.unwrap();assert!(!check);
}

#[cfg(test)]
#[tokio::test]
async fn unified_config_replacement_retires_exact_old_evidence_and_preserves_same_probe(){
    let db=test_db().await;
    let mut cfg=crate::tests::config();
    let site_id=crate::model::id();let origin=cfg.origins[0].id.clone();
    let mut site=Site{id:site_id.clone(),config:cfg.clone(),runtime:Runtime::default(),has_credentials:false};
    db.create(&site,"").await.unwrap();
    let snapshot=fixture_incarnation_snapshot(&db,&site_id).await;
    let generation=snapshot.states[&origin].clone();
    let sample=Sample{ts:801,ok:false,eligible:true,..Sample::default()};
    let mut batch=AlertEvidenceTransaction::begin(&db,&site_id,&snapshot.config,&snapshot.runtime,&[(origin.clone(),sample.clone())],801).await.unwrap();
    let evidence=batch.observe_and_settle(&origin,&generation,&sample,None,AlertEvidenceAction::Hold).await.unwrap().unwrap();
    batch.commit().await.unwrap();

    cfg.origins[0].name="ordinary rename".into();site.config=cfg.clone();
    db.update(&site,"").await.unwrap();
    let renamed=fixture_incarnation_snapshot(&db,&site_id).await;
    assert_eq!(renamed.states[&origin],generation);
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_alert_evidence(&mut tx,&site_id,&origin).await.unwrap(),Some(evidence));
    tx.rollback().await.unwrap();

    cfg.origins[0].health_url="https://fixture.example.net/replacement".into();
    site.config=cfg;
    db.update(&site,"").await.unwrap();
    let replacement=fixture_incarnation_snapshot(&db,&site_id).await;
    assert_ne!(replacement.states[&origin].incarnation,generation.incarnation);
    assert_eq!(replacement.states[&origin].state,0);
    let mut tx=db.pool.begin().await.unwrap();
    assert!(read_alert_evidence(&mut tx,&site_id,&origin).await.unwrap().is_none());
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn unified_legacy_generation_snapshot_and_state_only_stale_begin(){
    let db=test_db().await;
    let cfg=crate::tests::config();let origin=cfg.origins[0].id.clone();
    let legacy="fixture-unified-legacy";
    let raw_config=serde_json::to_string(&cfg).unwrap();
    let raw_runtime=serde_json::to_string(&Runtime::default()).unwrap();
    sqlx::query("INSERT INTO op_sites VALUES($1,$1,$2,'{}',$3,100)")
        .bind(legacy).bind(&raw_config).bind(&raw_runtime).execute(&db.pool).await.unwrap();
    let snapshot=prepare_generation_snapshot(&db,legacy,&raw_config,&raw_runtime).await.unwrap();
    assert_eq!(snapshot.states.len(),cfg.origins.len());
    assert!(snapshot.states.values().all(|s|s.state==0&&s.revision==0&&s.down_event_id.is_none()));
    assert_eq!(prepare_generation_snapshot(&db,legacy,&raw_config,&raw_runtime).await.unwrap().states,snapshot.states);
    let mut tx=db.pool.begin().await.unwrap();
    let _:String=sqlx::query_scalar("SELECT id FROM op_sites WHERE id=$1 FOR NO KEY UPDATE").bind(legacy).fetch_one(&mut *tx).await.unwrap();
    let expected=&snapshot.states[&origin];
    assert!(compare_replace_origin_alert_state(&mut tx,legacy,&origin,expected,&expected.incarnation,2,Some("fixture-receipt")).await.unwrap());
    tx.commit().await.unwrap();
    let changed=prepare_generation_snapshot(&db,legacy,&raw_config,&raw_runtime).await.unwrap();
    assert_eq!(changed.config,snapshot.config);assert_eq!(changed.runtime,snapshot.runtime);assert_ne!(changed.states,snapshot.states);
    let sample=Sample{ts:811,ok:false,eligible:true,..Sample::default()};
    assert!(AlertEvidenceTransaction::begin_with_source(&db,legacy,&snapshot,&[(origin.clone(),sample)],811,None).await.is_err());
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_checks WHERE site_id=$1 AND origin_id=$2 AND ts=811)").bind(legacy).bind(&origin).fetch_one(&db.pool).await.unwrap();
    assert!(!exists);
    assert_eq!(prepare_generation_snapshot(&db,legacy,&raw_config,&raw_runtime).await.unwrap().states,changed.states);

    let malformed="fixture-unified-legacy-extra";
    sqlx::query("INSERT INTO op_sites VALUES($1,$1,$2,'{}',$3,100)").bind(malformed).bind(&raw_config).bind(&raw_runtime).execute(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert!(insert_origin_alert_state(&mut tx,malformed,"unexpected","unexpected-generation").await.unwrap());
    tx.commit().await.unwrap();
    assert!(prepare_generation_snapshot(&db,malformed,&raw_config,&raw_runtime).await.is_err());
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_origin_alert_state WHERE site_id=$1").bind(malformed).fetch_one(&db.pool).await.unwrap();
    assert_eq!(n,1);
}

#[cfg(test)]
#[tokio::test]
async fn unified_health_commit_uncertain_cache_guard_invalidates_not_acknowledges(){
    // Pure cache guard test; no database commit or outcome is simulated.
    let at=tokio::time::Instant::now();
    let entry=Schedule{id:"fixture-site".into(),last_cycle:11,last_cloud_attempt:12,pending:false,..Schedule::default()};
    let other=Schedule{id:"fixture-other".into(),last_cycle:21,last_cloud_attempt:22,pending:true,..Schedule::default()};
    let state=tokio::sync::Mutex::new(ScheduleState{epoch:7,sites:Some(HashMap::from([(entry.id.clone(),entry),(other.id.clone(),other)])),retry_at:Some(at),retry_failures:2,..ScheduleState::default()});
    let rt=Runtime{last_cycle:31,last_cloud_attempt:32,pending:Some(Pending{from:"synthetic-a".into(),to:"synthetic-b".into(),since:30,request_id:String::new()}),..Runtime::default()};
    {
        let schedule=state.lock().await;
        assert_eq!(schedule.sites.as_ref().unwrap().get("fixture-site").map(|e|(e.last_cycle,e.last_cloud_attempt,e.pending)),Some((11,12,false)));
        HealthScheduleCommit{schedule,acknowledged:false}.complete("fixture-site",&rt);
    }
    {
        let schedule=state.lock().await;
        assert_eq!(schedule.epoch,8);
        assert_eq!(schedule.sites.as_ref().unwrap().get("fixture-site").map(|e|(e.last_cycle,e.last_cloud_attempt,e.pending)),Some((31,32,true)));
        assert_eq!(schedule.sites.as_ref().unwrap().get("fixture-other").map(|e|(e.last_cycle,e.last_cloud_attempt,e.pending)),Some((21,22,true)));
        assert_eq!((schedule.retry_at,schedule.retry_failures),(Some(at),2));
        let _unacknowledged=HealthScheduleCommit{schedule,acknowledged:false};
    }
    let state=state.lock().await;
    assert_eq!(state.epoch,9);
    assert!(state.sites.is_none());
    assert_eq!((state.retry_at,state.retry_failures),(None,0));
}
}

// Projection of the actual check/aggregate inputs in engine.rs. Presentation
// names, priority, provider upstream ports and cloudfront address-type do not
// enter the raw probe or aggregate_group. Group order affects failover rank,
// not the count-based aggregate; member order does not affect aggregate.
// The subject domain/provider/role and timeout are intentionally retained.
// Shared representative rows additionally require verified source provenance
// in the future engine integration; this projection alone does not prove that.
fn alert_raw_probe(origin:&Origin)->serde_json::Value{
    serde_json::json!({
        "target":origin.target,"health_url":origin.health_url,
        "connect_mode":origin.connect_mode,"connect_ip":origin.connect_ip,
        "host_header":origin.host_header,"body_contains":origin.body_contains,
        "failure_conditions":origin.failure_conditions
    })
}
fn origin_alert_identity_map(cfg:&Config)->Result<std::collections::BTreeMap<String,serde_json::Value>>{
    let mut ids=std::collections::BTreeMap::new();
    let shared=if cfg.representative.is_empty(){serde_json::Value::Null}else{
        serde_json::json!({"site":cfg.representative,"zone_id":cfg.zone_id,"interval":cfg.interval,"origin_mode":cfg.origin_mode,"ddns":cfg.mode==Mode::Ddns})
    };
    let context=serde_json::json!({"domain":cfg.domain,"provider":cfg.provider,"timeout":cfg.timeout,"shared":shared});
    let mut add=|origin:&Origin,role:&str,probe:serde_json::Value|->Result<()>{
        ensure!(!origin.id.is_empty()&&origin.id!="@public","origin alert identity invalid");
        let value=serde_json::json!({"context":context,"role":role,"probe":probe});
        ensure!(ids.insert(origin.id.clone(),value).is_none(),"duplicate origin alert identity");
        Ok(())
    };
    for origin in &cfg.origins{
        if cfg.origin_mode.grouped(){
            let mut members=origin.members.iter().map(|member|(member.id.clone(),alert_raw_probe(member))).collect::<Vec<_>>();
            members.sort_by(|a,b|a.0.cmp(&b.0));
            add(origin,"group",serde_json::json!({"target":origin.target,"minimum":origin.min_healthy,"members":members}))?;
            for member in &origin.members{
                // Raw member checks do not depend on group position or rank.
                add(member,"member",alert_raw_probe(member))?;
            }
        }else{
            add(origin,if cfg.provider==Provider::Standalone{"standalone"}else{"direct"},alert_raw_probe(origin))?;
        }
    }
    Ok(ids)
}

// Caller MUST hold the existing parent site's write lock, except on creation
// where the just-inserted parent is already transaction-owned. No alert state
// is inferred from previous health history or from a reused mutable ID.
async fn reconcile_origin_alert_incarnations<'a>(mut tx:sqlx::Transaction<'a,sqlx::Postgres>,site:&str,previous:Option<&Config>,next:&Config)->Result<sqlx::Transaction<'a,sqlx::Postgres>>{
    // Existing legal replacement of malformed old config remains possible;
    // unverified old identities are never inherited. Validate new identities
    // before modifying any child rows.
    let before=previous.and_then(|cfg|origin_alert_identity_map(cfg).ok()).unwrap_or_default();
    let after=origin_alert_identity_map(next)?;
    let stored:Vec<String>=sqlx::query_scalar("SELECT origin_id FROM op_origin_alert_state WHERE site_id=$1 ORDER BY origin_id").bind(site).fetch_all(&mut *tx).await?;
    for origin in stored{
        if !after.contains_key(&origin){
            // The existing FK cascades only this retired origin's evidence.
            sqlx::query("DELETE FROM op_origin_alert_state WHERE site_id=$1 AND origin_id=$2").bind(site).bind(&origin).execute(&mut *tx).await?;
        }
    }
    for (origin,identity) in after{
        if let Some(existing)=read_origin_alert_state(&mut tx,site,&origin).await?{
            if before.get(&origin)!=Some(&identity){
                let new=crate::model::id();
                ensure!(new!=existing.incarnation,"origin alert generation collision");
                // Ownership of the entire parent tx crosses retirement;
                // failure/cancellation cannot return a partially edited tx.
                tx=origin_alert_evidence_store::retire_alert_evidence_then_replace(tx,site,&origin,&existing,&new).await?;
            }
        }else{
            ensure!(insert_origin_alert_state(&mut tx,site,&origin,&crate::model::id()).await?,"origin alert incarnation inserted concurrently");
        }
    }
    Ok(tx)
}

#[cfg(test)]
#[tokio::test]
async fn origin_alert_config_writes_preserve_replace_remove_and_recreate_incarnations(){
    let db=test_db().await;
    let mut cfg=crate::tests::config();
    let site_id=crate::model::id();
    let origin=cfg.origins[0].id.clone();
    let removed=cfg.origins[1].id.clone();
    let removed_origin=cfg.origins[1].clone();
    let mut site=Site{id:site_id.clone(),config:cfg.clone(),runtime:Runtime::default(),has_credentials:false};
    db.create(&site,"").await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let first=read_origin_alert_state(&mut tx,&site_id,&origin).await.unwrap().unwrap();
    let removed_first=read_origin_alert_state(&mut tx,&site_id,&removed).await.unwrap().unwrap();
    assert_eq!(first.state,0);
    assert!(compare_replace_origin_alert_state(&mut tx,&site_id,&origin,&first,&first.incarnation,2,Some("synthetic-prior-down")).await.unwrap());
    tx.commit().await.unwrap();

    cfg.origins[0].name="presentation-only rename".into();
    site.config=cfg.clone();
    db.update(&site,"").await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let preserved=read_origin_alert_state(&mut tx,&site_id,&origin).await.unwrap().unwrap();
    assert_eq!(preserved.incarnation,first.incarnation);
    assert_eq!(preserved.state,2);
    assert_eq!(preserved.down_event_id.as_deref(),Some("synthetic-prior-down"));
    tx.rollback().await.unwrap();

    cfg.origins[0].health_url="https://fixture.example.net/new-check".into();
    cfg.origins.remove(1);
    site.config=cfg.clone();
    db.update(&site,"").await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let replacement=read_origin_alert_state(&mut tx,&site_id,&origin).await.unwrap().unwrap();
    assert_ne!(replacement.incarnation,first.incarnation);
    assert_eq!(replacement.state,0);
    assert_eq!(replacement.down_event_id,None);
    assert!(read_origin_alert_state(&mut tx,&site_id,&removed).await.unwrap().is_none());
    tx.rollback().await.unwrap();

    cfg.origins.push(removed_origin);
    site.config=cfg;
    db.update(&site,"").await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let recreated=read_origin_alert_state(&mut tx,&site_id,&removed).await.unwrap().unwrap();
    assert_ne!(recreated.incarnation,removed_first.incarnation);
    assert_eq!(recreated.state,0);
    assert_eq!(recreated.revision,0);
    assert!(!compare_replace_origin_alert_state(&mut tx,&site_id,&removed,&removed_first,&removed_first.incarnation,1,None).await.unwrap());
    assert_eq!(read_origin_alert_state(&mut tx,&site_id,&origin).await.unwrap(),Some(replacement));
    tx.rollback().await.unwrap();
}

#[cfg(test)]
#[test]
fn origin_alert_identity_group_order_rank_and_member_projection(){
    let mut cfg=crate::tests::config();
    let mut group=cfg.origins[0].clone();
    group.id=crate::model::id();
    group.members=vec![cfg.origins[0].clone(),cfg.origins[1].clone()];
    group.min_healthy=1;
    cfg.origin_mode=OriginMode::LocalGroup;
    cfg.origins=vec![group];
    let initial=origin_alert_identity_map(&cfg).unwrap();
    let group_id=cfg.origins[0].id.clone();
    let member_id=cfg.origins[0].members[0].id.clone();
    let other_id=cfg.origins[0].members[1].id.clone();
    cfg.origins[0].priority=Some(7);
    cfg.origins[0].name="renamed group".into();
    cfg.origins[0].members.reverse();
    cfg.origins[0].members[0].name="renamed member".into();
    assert_eq!(origin_alert_identity_map(&cfg).unwrap(),initial);
    cfg.origins[0].min_healthy=2;
    let minimum=origin_alert_identity_map(&cfg).unwrap();
    assert_ne!(minimum[&group_id],initial[&group_id]);
    assert_eq!(minimum[&member_id],initial[&member_id]);
    assert_eq!(minimum[&other_id],initial[&other_id]);
    let edited=cfg.origins[0].members.iter_mut().find(|m|m.id==member_id).unwrap();
    edited.host_header="fixture-other-host.example.net".into();
    let replacement=origin_alert_identity_map(&cfg).unwrap();
    assert_ne!(replacement[&member_id],minimum[&member_id]);
    assert_ne!(replacement[&group_id],minimum[&group_id]);
    assert_eq!(replacement[&other_id],minimum[&other_id]);
    cfg.origins[0].members[0].id=group_id;
    assert!(origin_alert_identity_map(&cfg).is_err());
}

#[cfg(test)]
#[tokio::test]
async fn origin_alert_configuration_legacy_and_standalone_boundaries(){
    let db=test_db().await;
    let cfg=crate::tests::config();
    let site_id=crate::model::id();
    let origin=cfg.origins[0].id.clone();
    let site=Site{id:site_id.clone(),config:cfg.clone(),runtime:Runtime::default(),has_credentials:false};
    db.create(&site,"").await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let prior=read_origin_alert_state(&mut tx,&site_id,&origin).await.unwrap().unwrap();
    assert!(compare_replace_origin_alert_state(&mut tx,&site_id,&origin,&prior,&prior.incarnation,2,Some("synthetic-old")).await.unwrap());
    tx.commit().await.unwrap();
    // Original ordinary update permits replacing an unreadable old config.
    sqlx::query("UPDATE op_sites SET config=$1 WHERE id=$2").bind("{\"legacy_invalid\":true}").bind(&site_id).execute(&db.pool).await.unwrap();
    db.update(&site,"").await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let replacement=read_origin_alert_state(&mut tx,&site_id,&origin).await.unwrap().unwrap();
    assert_ne!(replacement.incarnation,prior.incarnation);
    assert_eq!(replacement.state,0);
    assert_eq!(replacement.down_event_id,None);
    tx.rollback().await.unwrap();

    // New duplicate identities must reject the entire config/state write.
    let before_raw:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1").bind(&site_id).fetch_one(&db.pool).await.unwrap();
    let before_snapshot=origin_alert_evidence_store::fixture_incarnation_snapshot(&db,&site_id).await;
    let mut duplicate=site.clone();
    duplicate.config.origins[1].id=origin.clone();
    assert!(db.update(&duplicate,"").await.is_err());
    let after_raw:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1").bind(&site_id).fetch_one(&db.pool).await.unwrap();
    assert_eq!(after_raw,before_raw);
    let after_snapshot=origin_alert_evidence_store::fixture_incarnation_snapshot(&db,&site_id).await;
    assert_eq!(after_snapshot.config,before_snapshot.config);
    assert_eq!(after_snapshot.runtime,before_snapshot.runtime);
    assert_eq!(after_snapshot.states,before_snapshot.states);
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_origin_alert_state(&mut tx,&site_id,&origin).await.unwrap(),Some(replacement));
    tx.rollback().await.unwrap();

    let mut cfg=crate::tests::config();
    cfg.provider=Provider::Standalone;cfg.mode=Mode::Monitor;cfg.zone_id.clear();
    cfg.public_url=format!("https://{}/",cfg.domain);cfg.origins.truncate(1);
    cfg.origins[0].target=cfg.domain.clone();cfg.origins[0].health_url=cfg.public_url.clone();
    cfg.validate(&Credentials::default()).unwrap();
    let standalone_id=crate::model::id();
    let standalone_origin=cfg.origins[0].id.clone();
    let mut standalone=Site{id:standalone_id.clone(),config:cfg,runtime:Runtime::default(),has_credentials:false};
    db.create(&standalone,"").await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    let state=read_origin_alert_state(&mut tx,&standalone_id,&standalone_origin).await.unwrap().unwrap();
    tx.rollback().await.unwrap();
    standalone.config.enabled=false;
    db.toggle_standalone(&standalone).await.unwrap();
    standalone.config.origins[0].name="renamed standalone".into();
    db.update_standalone(&standalone).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_origin_alert_state(&mut tx,&standalone_id,&standalone_origin).await.unwrap(),Some(state.clone()));
    tx.rollback().await.unwrap();

    let mut raw=serde_json::to_value(&standalone.config).unwrap();
    raw["legacy_extension"]=serde_json::json!({"keep":true});
    let raw=serde_json::to_string(&raw).unwrap();
    sqlx::query("UPDATE op_sites SET config=$1 WHERE id=$2").bind(&raw).bind(&standalone_id).execute(&db.pool).await.unwrap();
    assert!(db.update_standalone(&standalone).await.is_err());
    let actual:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1").bind(&standalone_id).fetch_one(&db.pool).await.unwrap();
    assert_eq!(actual,raw);
    let mut tx=db.pool.begin().await.unwrap();
    assert_eq!(read_origin_alert_state(&mut tx,&standalone_id,&standalone_origin).await.unwrap(),Some(state));
    tx.rollback().await.unwrap();
}
