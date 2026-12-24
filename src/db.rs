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
        sqlx::raw_sql(include_str!("migrations/011_read_keys.sql")).execute(&mut *tx).await?;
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
            for (origin,health) in &rt.health {
                if health.status==HealthStatus::Unhealthy { rt.open_origins.insert(origin.clone()); }
            }
            rt.all_down_open |= rt.status=="no_healthy";
            rt.restarting=true;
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
        ensure!(known_keys(&raw,&serde_json::to_value(typed)?),"旧配置包含未识别扩展字段，保留原配置；可继续监测或暂停");
        let changed=sqlx::query("UPDATE op_sites SET config=$1,runtime=$2,updated_at=$3 WHERE id=$4 AND config::jsonb->>'provider'='standalone' AND config::jsonb->>'domain'=$5")
            .bind(serde_json::to_string(&site.config)?).bind(serde_json::to_string(&site.runtime)?).bind(now()).bind(&site.id).bind(&site.config.domain)
            .execute(&mut *tx).await?.rows_affected();
        ensure!(changed==1,"独立监测身份已变化，不能自动替换原站点");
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
        sqlx::query("UPDATE op_sites SET resource_key=$1,config=$2,secret=$3,runtime=$4,updated_at=$5 WHERE id=$6")
            .bind(Self::resource_key(site,&owner)).bind(serde_json::to_string(&site.config)?).bind(secret).bind(serde_json::to_string(&site.runtime)?).bind(now()).bind(&site.id).execute(&mut *tx).await?;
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
        let mut tx = self.pool.begin().await?;
        // Insert checks before taking the FK parent's UPDATE lock. During
        // first Timescale chunk creation the insert can need a stronger lock
        // on op_sites; concurrent distinct-site updates must not hold it first.
        // Runtime, samples, events and outbox still commit atomically below.
        // Use numbered parameters on both backends, staying below SQLite's 999-variable limit.
        for batch in samples.chunks(100) {
            let sql = format!("INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail) VALUES {} ON CONFLICT(site_id,origin_id,ts) DO NOTHING", placeholders(batch.len(), 8));
            let mut query = sqlx::query(&sql);
            for (origin, s) in batch {
                query = query.bind(site).bind(origin).bind(s.ts).bind(i64::from(s.ok))
                    .bind(i64::from(s.eligible)).bind(s.latency).bind(s.status_code).bind(&s.detail);
            }
            query.execute(&mut *tx).await?;
        }
        sqlx::query("UPDATE op_sites SET runtime=$1 WHERE id=$2").bind(serde_json::to_string(rt)?).bind(site).execute(&mut *tx).await?;
        for batch in events.chunks(100) {
            let sql = format!("INSERT INTO op_events(id,site_id,ts,kind,message,from_origin,to_origin,request_id) VALUES {}", placeholders(batch.len(), 8));
            let mut query = sqlx::query(&sql);
            for e in batch {
                query = query.bind(&e.id).bind(&e.site_id).bind(e.ts).bind(&e.kind).bind(&e.message)
                    .bind(&e.from_origin).bind(&e.to_origin).bind(&e.request_id);
            }
            query.execute(&mut *tx).await?;
        }
        if !events.is_empty(){crate::notifications::enqueue(&mut tx,site,events).await?;}
        tx.commit().await?;
        let mut schedule=self.schedules.lock().await;
        // A successful probe commit is reflected in-memory but sends no database notification.
        schedule.epoch=schedule.epoch.wrapping_add(1);
        if let Some(entry)=schedule.sites.as_mut().and_then(|sites|sites.get_mut(site)){
            entry.last_cycle=rt.last_cycle;
            entry.last_cloud_attempt=rt.last_cloud_attempt;
            entry.pending=rt.pending.is_some();
        }
        Ok(())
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
    sqlx::query("DROP TABLE op_read_keys, op_origin_alert_state").execute(&mut *tx).await.unwrap();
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
