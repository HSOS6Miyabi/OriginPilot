use crate::model::*;
#[path = "db_probe_pg.rs"]
mod probe_pg;
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use anyhow::{anyhow, ensure, Context, Result};
use rand::{rngs::OsRng, RngCore};
use serde::Serialize;
use sqlx::{migrate::MigrateDatabase, Sqlite, any::{AnyPoolOptions, AnyRow}, sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions}, AnyPool, Row, SqlitePool};
use std::{collections::HashMap, path::Path, sync::Arc, time::{Duration, Instant}};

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

pub async fn bootstrap(path: &Path) -> Result<SqlitePool> {
    let options = SqliteConnectOptions::new().filename(path).create_if_missing(true).journal_mode(SqliteJournalMode::Wal).busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new().max_connections(1).connect_with(options).await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS installation (id INTEGER PRIMARY KEY CHECK(id=1), db_kind TEXT NOT NULL, db_url TEXT NOT NULL, password_hash TEXT NOT NULL)").execute(&pool).await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS accounts (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)))").execute(&pool).await?;
    let enabled_column:i64=sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info('accounts') WHERE name='enabled'").fetch_one(&pool).await?;
    if enabled_column==0{
        sqlx::query("ALTER TABLE accounts ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1))").execute(&pool).await?;
    }
    sqlx::query("CREATE TABLE IF NOT EXISTS retired_accounts (username TEXT PRIMARY KEY)").execute(&pool).await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS account_settings (id INTEGER PRIMARY KEY CHECK(id=1), registration_enabled INTEGER NOT NULL CHECK(registration_enabled IN (0,1)))").execute(&pool).await?;
    sqlx::query("INSERT INTO account_settings(id,registration_enabled) VALUES(1,0) ON CONFLICT(id) DO NOTHING").execute(&pool).await?;
    let mut tx=pool.begin().await?;
    sqlx::raw_sql(include_str!("bootstrap_sessions.sql")).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM auth_sessions WHERE expires_at<=?").bind(crate::model::now()).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(pool)
}
#[derive(Clone)]
pub struct Db {
    pub pool: AnyPool,
    pub kind: String,
    schedules: Arc<tokio::sync::Mutex<Option<ScheduleCache>>>,
}

struct ScheduleCache {
    loaded: Instant,
    sites: HashMap<String, Schedule>,
}

#[derive(Clone, Debug, Default)]
pub struct Schedule {
    pub id: String,
    pub owner: String,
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
pub struct Report { pub since: i64, pub until: i64, pub bucket_seconds: i64, pub buckets: Vec<Bucket>, pub events: Vec<Event> }

fn decode_site(row: &AnyRow) -> Result<(Site, String)> {
    let config: Config = serde_json::from_str(&row.try_get::<String, _>("config")?)?;
    let runtime: Runtime = serde_json::from_str(&row.try_get::<String, _>("runtime")?)?;
    let secret: String = row.try_get("secret")?;
    Ok((Site { id: row.try_get("id")?, config, runtime, has_credentials: !secret.is_empty() }, secret))
}
fn event_row(r: &AnyRow) -> Result<Event> {
    Ok(Event { id: r.try_get("id")?, site_id: r.try_get("site_id")?, ts: r.try_get("ts")?, kind: r.try_get("kind")?, message: r.try_get("message")?, from_origin: r.try_get("from_origin")?, to_origin: r.try_get("to_origin")?, request_id: r.try_get("request_id")? })
}
pub(crate) fn sqlite_setup_url(path:&Path)->Result<String> {
    let filename=path.to_str().context("SQLite 数据库路径必须为 UTF-8")?;
    // Keep the path opaque to SQLx Any's URL parser, then SQLx SQLite
    // percent-decodes it back to the native filename (including a Windows
    // verbatim prefix, backslashes, and any literal query/fragment characters).
    let encoded=percent_encoding::utf8_percent_encode(filename,percent_encoding::NON_ALPHANUMERIC);
    Ok(format!("sqlite:{encoded}?mode=rwc"))
}

#[cfg(test)]
#[test]
fn sqlite_setup_url_roundtrips_portable_filenames() {
    for filename in ["/tmp/data ? # % 測試/monitor.sqlite", r"\\?\C:\Data with spaces#100%\monitor.sqlite"] {
        let path=Path::new(filename);
        let url=sqlite_setup_url(path).unwrap();
        let any:url::Url=url.parse().unwrap();
        assert_eq!(any.scheme(),"sqlite");
        assert_eq!(any.query(),Some("mode=rwc"));
        assert_eq!(any.fragment(),None);
        let sqlite:SqliteConnectOptions=any.as_str().parse().unwrap();
        assert_eq!(sqlite.get_filename(),path);
    }
}

pub fn database_kind(url:&str)->Result<&'static str> {
    if url.starts_with("sqlite:") { Ok("sqlite") }
    else if url.starts_with("postgres://") || url.starts_with("postgresql://") { Ok("postgresql") }
    else { Err(anyhow!("数据库连接地址必须使用 sqlite:、postgres: 或 postgresql:")) }
}
const SQLITE_SCHEMA_VERSION:i64=7;
const POSTGRES_SCHEMA_VERSION:i64=9;

// PostgreSQL remains the connection protocol, but probe storage is TimescaleDB
// only. Existing populated tables are converted explicitly by the operator.
async fn timescale_before_migrate(tx: &mut sqlx::Transaction<'_, sqlx::Any>) -> Result<bool> {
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

async fn timescale_check_dimension(tx: &mut sqlx::Transaction<'_, sqlx::Any>) -> Result<()> {
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM timescaledb_information.dimensions
         WHERE hypertable_schema='public' AND hypertable_name='op_checks'
           AND dimension_number=1 AND column_name='ts' AND integer_interval>0)",
    ).fetch_one(&mut **tx).await?;
    ensure!(valid, "public.op_checks must be a TimescaleDB hypertable; stop all writers and run ops/postgres/timescale-op-checks.sql");
    Ok(())
}

// Markers separate complete SQL statements, including dollar-quoted functions.
async fn execute_typed_migration(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    source: &'static str,
) -> Result<()> {
    for statement in source.split("\n-- op:statement\n").map(str::trim).filter(|s| !s.is_empty()) {
        sqlx::query(statement).execute(&mut **tx).await?;
    }
    Ok(())
}

async fn migrate(pool:&AnyPool,kind:&str)->Result<()> {
    let schema_version=if kind=="postgresql"{POSTGRES_SCHEMA_VERSION}else{SQLITE_SCHEMA_VERSION};
    let mut tx=pool.begin().await?;
    let fresh_timescale = if kind=="postgresql" {
        sqlx::query("SELECT pg_advisory_xact_lock(418027310214)").execute(&mut *tx).await?;
        timescale_before_migrate(&mut tx).await?
    } else {
        false
    };
    sqlx::query("CREATE TABLE IF NOT EXISTS op_schema_version (id BIGINT PRIMARY KEY CHECK (id=1), version BIGINT NOT NULL)").execute(&mut *tx).await?;
    sqlx::query("INSERT INTO op_schema_version(id,version) VALUES(1,0) ON CONFLICT(id) DO NOTHING").execute(&mut *tx).await?;
    let version:i64=sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(&mut *tx).await?;
    ensure!((0..=schema_version).contains(&version),"数据库结构版本高于当前程序支持的版本");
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
        sqlx::query("UPDATE op_schema_version SET version=7 WHERE id=1").execute(&mut *tx).await?;
        execute_typed_migration(&mut tx, include_str!("migrations/008_probe_storage_pg.sql")).await?;
        execute_typed_migration(&mut tx, include_str!("migrations/009_event_storage_pg.sql")).await?;
    } else if kind=="postgresql" {
        ensure!(version>=POSTGRES_SCHEMA_VERSION,"stop all OriginPilot writers and run the typed storage migrations before starting; see ops/postgres/README.md");
    }
    sqlx::query("UPDATE op_schema_version SET version=$1 WHERE id=1").bind(schema_version).execute(&mut *tx).await?;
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
    pub async fn connect(kind: &str, url: &str) -> Result<Self> {
        ensure!(database_kind(url)? == kind, "数据库连接地址与类型不符");
        if kind == "sqlite" && !url.contains(":memory:") && !Sqlite::database_exists(url).await? {
            Sqlite::create_database(url).await.context("无法创建 SQLite 数据库")?;
        }
        let options = || AnyPoolOptions::new().max_connections(if kind == "sqlite" {1} else {8}).acquire_timeout(Duration::from_secs(10));
        let pool = match options().connect(url).await {
            Ok(pool) => pool,
            Err(e) if kind == "postgresql" && e.as_database_error().and_then(|d| d.code()).as_deref() == Some("3D000") => {
                return Err(anyhow!("OriginPilot requires an existing database: provision the database and install TimescaleDB before connecting"));
            }
            Err(e) => return Err(e).context("无法连接数据库"),
        };
        if kind == "sqlite" {
            sqlx::query("PRAGMA journal_mode=WAL").execute(&pool).await?;
            sqlx::query("PRAGMA foreign_keys=ON").execute(&pool).await?;
            sqlx::query("PRAGMA busy_timeout=5000").execute(&pool).await?;
            let mut conn=pool.acquire().await?;
            let tables:i64=sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetch_one(&mut *conn).await?;
            let mode:i64=sqlx::query_scalar("PRAGMA auto_vacuum").fetch_one(&mut *conn).await?;
            if tables==0 && mode==0 {
                sqlx::query("PRAGMA auto_vacuum=INCREMENTAL").execute(&mut *conn).await?;
                // Opening in WAL mode may already have initialized the database header.
                sqlx::query("VACUUM").execute(&mut *conn).await?;
            }
        }
        migrate(&pool,kind).await.context("无法升级数据库结构")?;
        Ok(Self { pool, kind: kind.into(), schedules: Arc::default() })
    }
    pub async fn reset_runtime(&self)->Result<()> {
        let mut tx=self.pool.begin().await?;
        let rows=sqlx::query("SELECT id,runtime FROM op_sites").fetch_all(&mut *tx).await?;
        for row in rows {
            let id:String=row.try_get("id")?;
            let mut rt:Runtime=serde_json::from_str(&row.try_get::<String,_>("runtime")?)?;
            rt.reset_observations();
            sqlx::query("UPDATE op_sites SET runtime=$1 WHERE id=$2").bind(serde_json::to_string(&rt)?).bind(id).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        *self.schedules.lock().await=None;
        Ok(())
    }
    #[cfg(test)]
    pub async fn list(&self) -> Result<Vec<Site>> {
        let rows = sqlx::query("SELECT id,config,secret,runtime FROM op_sites ORDER BY updated_at DESC,id").fetch_all(&self.pool).await?;
        rows.iter().map(|r| decode_site(r).map(|(s,_)| s)).collect()
    }
    pub async fn schedules(&self) -> Result<Vec<Schedule>> {
        // The controller shares one schedule across all workers. A periodic reload also
        // reconciles writes completed by the database after a caller was cancelled.
        let mut cache=self.schedules.lock().await;
        if let Some(current)=cache.as_ref().filter(|c|c.loaded.elapsed()<Duration::from_secs(60)){
            return Ok(current.sites.values().cloned().collect());
        }
        #[derive(serde::Deserialize)]
        struct Timing { enabled:bool, interval:u64, mode:Mode, #[serde(default)] origin_mode:OriginMode }
        #[derive(Default,serde::Deserialize)]
        #[serde(default)]
        struct Progress { last_cycle:i64, last_cloud_attempt:i64, pending:Option<serde::de::IgnoredAny> }

        let rows=sqlx::query("SELECT s.id,s.updated_at,s.config,s.runtime,o.username FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id").fetch_all(&self.pool).await?;
        let mut sites=HashMap::with_capacity(rows.len());
        for r in rows {
            let id:String=r.try_get("id")?;
            let cfg:Timing=serde_json::from_str(r.try_get("config")?)?;
            let rt:Progress=serde_json::from_str(r.try_get("runtime")?)?;
            sites.insert(id.clone(),Schedule {
                id, owner:r.try_get("username")?, updated_at:r.try_get("updated_at")?, enabled:cfg.enabled, interval:cfg.interval,mode:cfg.mode,origin_mode:cfg.origin_mode,
                last_cycle:rt.last_cycle, last_cloud_attempt:rt.last_cloud_attempt, pending:rt.pending.is_some(),
            });
        }
        let result=sites.values().cloned().collect();
        *cache=Some(ScheduleCache{loaded:Instant::now(),sites});
        Ok(result)
    }
    pub async fn get(&self, id: &str) -> Result<Option<(Site,String)>> {
        sqlx::query("SELECT id,config,secret,runtime FROM op_sites WHERE id=$1").bind(id).fetch_optional(&self.pool).await?.as_ref().map(decode_site).transpose()
    }
    pub async fn list_owned(&self, username:&str) -> Result<Vec<Site>> {
        let rows=sqlx::query("SELECT s.id,s.config,s.secret,s.runtime FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id WHERE o.username=$1 ORDER BY s.updated_at DESC,s.id").bind(username).fetch_all(&self.pool).await?;
        rows.iter().map(|r|decode_site(r).map(|(s,_)|s)).collect()
    }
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
            let cfg:Config=serde_json::from_str(&row.try_get::<String,_>("config")?)?;
            let mut rt:Runtime=serde_json::from_str(&row.try_get::<String,_>("runtime")?)?;
            rt.reset_observations();
            if !cfg.enabled&&rt.pending.is_none(){rt.status="paused".into();}
            sqlx::query("UPDATE op_sites SET runtime=$1,updated_at=$2 WHERE id=$3").bind(serde_json::to_string(&rt)?).bind(now()).bind(id).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        *self.schedules.lock().await=None;
        Ok(())
    }
    pub async fn delete_owned(&self,username:&str)->Result<u64>{
        let mut tx=self.pool.begin().await?;
        for statement in [
            if self.kind=="postgresql" {probe_pg::DELETE_OWNED} else {"DELETE FROM op_checks WHERE site_id IN (SELECT site_id FROM op_site_owners WHERE username=$1)"},
            "DELETE FROM op_events WHERE site_id IN (SELECT site_id FROM op_site_owners WHERE username=$1)",
        ]{
            sqlx::query(statement).bind(username).execute(&mut *tx).await?;
        }
        let deleted=sqlx::query("DELETE FROM op_sites WHERE id IN (SELECT site_id FROM op_site_owners WHERE username=$1)").bind(username).execute(&mut *tx).await?.rows_affected();
        sqlx::query("DELETE FROM op_site_owners WHERE username=$1").bind(username).execute(&mut *tx).await?;
        tx.commit().await?;
        *self.schedules.lock().await=None;
        Ok(deleted)
    }
    pub async fn get_owned(&self,id:&str,username:&str)->Result<Option<(Site,String)>> {
        sqlx::query("SELECT s.id,s.config,s.secret,s.runtime FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id WHERE s.id=$1 AND o.username=$2").bind(id).bind(username).fetch_optional(&self.pool).await?.as_ref().map(decode_site).transpose()
    }
    fn resource_key(site:&Site,username:&str)->String {
        let key=site.config.resource_key();
        if username=="admin" || matches!(site.config.mode,Mode::Automatic|Mode::Ddns) {key} else {format!("user:{username}:{key}")}
    }
    pub async fn ensure_dns_can_provision(&self,site_id:&str,config:&Config)->Result<()> {
        let Some(scope)=config.dns_write_scope() else{return Ok(())};
        let rows=sqlx::query("SELECT config FROM op_sites WHERE id<>$1").bind(site_id).fetch_all(&self.pool).await?;
        for row in rows {
            let other:Config=serde_json::from_str(&row.try_get::<String,_>("config")?)?;
            ensure!(other.dns_write_scope().as_deref()!=Some(scope.as_str()),
                "Cannot create a missing DNS record while another writer is configured for this zone/name/type");
        }
        Ok(())
    }
    async fn guard_dns_write_scope(tx:&mut sqlx::Transaction<'_,sqlx::Any>,site:&Site)->Result<()> {
        let Some(scope)=site.config.dns_write_scope() else{return Ok(())};
        // Serialize configuration claims without replacing legacy explicit
        // record IDs. This lock is only for saving site configurations, not polling.
        sqlx::query("UPDATE op_schema_version SET version=version WHERE id=1").execute(&mut **tx).await?;
        let rows=sqlx::query("SELECT config,runtime FROM op_sites WHERE id<>$1").bind(&site.id).fetch_all(&mut **tx).await?;
        for row in rows {
            let other:Config=serde_json::from_str(&row.try_get::<String,_>("config")?)?;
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
        let mut tx=self.pool.begin().await?;
        Self::guard_dns_write_scope(&mut tx,site).await?;
        sqlx::query("INSERT INTO op_sites(id,resource_key,config,secret,runtime,updated_at) VALUES($1,$2,$3,$4,$5,$6)")
            .bind(&site.id).bind(Self::resource_key(site,username)).bind(serde_json::to_string(&site.config)?).bind(secret).bind(serde_json::to_string(&site.runtime)?).bind(now()).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO op_site_owners(site_id,username) VALUES($1,$2)").bind(&site.id).bind(username).execute(&mut *tx).await?;
        tx.commit().await?;
        *self.schedules.lock().await=None;
        Ok(())
    }
    pub async fn update(&self, site: &Site, secret: &str) -> Result<()> {
        let owner=self.owner(&site.id).await?.ok_or_else(||anyhow!("站点不存在"))?;
        let mut tx=self.pool.begin().await?;
        Self::guard_dns_write_scope(&mut tx,site).await?;
        sqlx::query("UPDATE op_sites SET resource_key=$1,config=$2,secret=$3,runtime=$4,updated_at=$5 WHERE id=$6")
            .bind(Self::resource_key(site,&owner)).bind(serde_json::to_string(&site.config)?).bind(secret).bind(serde_json::to_string(&site.runtime)?).bind(now()).bind(&site.id).execute(&mut *tx).await?;
        tx.commit().await?;
        *self.schedules.lock().await=None;
        Ok(())
    }
    pub async fn delete(&self, site: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        // Explicit deletion also works if a SQLite connection was re-established.
        sqlx::query(if self.kind=="postgresql" {probe_pg::DELETE_SITE} else {"DELETE FROM op_checks WHERE site_id=$1"}).bind(site).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM op_events WHERE site_id=$1").bind(site).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM op_site_owners WHERE site_id=$1").bind(site).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM op_sites WHERE id=$1").bind(site).execute(&mut *tx).await?;
        tx.commit().await?;
        *self.schedules.lock().await=None;
        Ok(())
    }
    pub async fn commit(&self, site: &str, rt: &Runtime, samples: &[(String,Sample)], events: &[Event]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        // Insert checks before taking the FK parent's UPDATE lock. During
        // first Timescale chunk creation the insert can need a stronger lock
        // on op_sites; concurrent distinct-site updates must not hold it first.
        // Runtime, samples, events and outbox still commit atomically below.
        // Use numbered parameters on both backends, staying below SQLite's 999-variable limit.
        if self.kind=="postgresql" {
            probe_pg::commit_checks(&mut tx,site,samples).await?;
        } else { for batch in samples.chunks(100) {
            let sql = format!("INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail) VALUES {} ON CONFLICT(site_id,origin_id,ts) DO NOTHING", placeholders(batch.len(), 8));
            let mut query = sqlx::query(&sql);
            for (origin, s) in batch {
                query = query.bind(site).bind(origin).bind(s.ts).bind(i64::from(s.ok))
                    .bind(i64::from(s.eligible)).bind(s.latency).bind(s.status_code).bind(&s.detail);
            }
            query.execute(&mut *tx).await?;
        } }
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
        if let Some(entry)=self.schedules.lock().await.as_mut().and_then(|c|c.sites.get_mut(site)){
            entry.last_cycle=rt.last_cycle;
            entry.last_cloud_attempt=rt.last_cloud_attempt;
            entry.pending=rt.pending.is_some();
        }
        Ok(())
    }
    pub async fn metrics_owned(&self,username:&str)->Result<Vec<Metric>> {
        let rows=sqlx::query(if self.kind=="postgresql" {probe_pg::OWNED_METRICS} else {"SELECT c.site_id,COUNT(*) AS total,CAST(SUM(c.ok) AS BIGINT) AS passed,CAST(AVG(c.latency) AS BIGINT) AS avg_ms FROM op_site_owners o JOIN op_checks c ON c.site_id=o.site_id WHERE o.username=$1 AND c.origin_id='@public' AND c.ts >= $2 GROUP BY c.site_id"}).bind(username).bind(now()-86400).fetch_all(&self.pool).await?;
        rows.iter().map(|r|Ok(Metric{site_id:r.try_get("site_id")?,total:r.try_get("total")?,passed:r.try_get("passed")?,avg_ms:r.try_get("avg_ms")?})).collect()
    }
    pub async fn events_owned(&self,username:&str,since:i64,limit:i64)->Result<Vec<Event>> {
        let rows=sqlx::query("SELECT e.id,e.site_id,e.ts,e.kind,e.message,e.from_origin,e.to_origin,e.request_id FROM op_events e JOIN op_site_owners o ON o.site_id=e.site_id WHERE o.username=$1 AND e.ts >= $2 ORDER BY e.ts DESC,e.id LIMIT $3").bind(username).bind(since).bind(limit).fetch_all(&self.pool).await?;
        rows.iter().map(event_row).collect()
    }
    #[cfg(test)]
    pub async fn metrics(&self) -> Result<Vec<Metric>> {
        let rows = sqlx::query(if self.kind=="postgresql" {probe_pg::PUBLIC_METRICS} else {"SELECT site_id,COUNT(*) AS total,CAST(SUM(ok) AS BIGINT) AS passed,CAST(AVG(latency) AS BIGINT) AS avg_ms FROM op_checks WHERE origin_id='@public' AND ts >= $1 GROUP BY site_id"}).bind(now()-86400).fetch_all(&self.pool).await?;
        rows.iter().map(|r| Ok(Metric { site_id:r.try_get("site_id")?, total:r.try_get("total")?, passed:r.try_get("passed")?, avg_ms:r.try_get("avg_ms")? })).collect()
    }
    #[cfg(test)]
    pub async fn events(&self, site: Option<&str>, since: i64, limit: i64) -> Result<Vec<Event>> {
        let rows = if let Some(site) = site {
            sqlx::query(if self.kind=="postgresql" {"SELECT e.id,e.site_id,e.ts,COALESCE(k.name,e.kind) AS kind,e.message,COALESCE(NULLIF(e.from_origin,''),host(e.from_ip),'') AS from_origin,COALESCE(NULLIF(e.to_origin,''),host(e.to_ip),'') AS to_origin,e.request_id FROM op_events e LEFT JOIN op_event_kind_catalog k ON k.id=e.kind_code WHERE e.site_id=$1 AND e.ts >= $2 ORDER BY e.ts DESC,e.id LIMIT $3"} else {"SELECT id,site_id,ts,kind,message,from_origin,to_origin,request_id FROM op_events WHERE site_id=$1 AND ts >= $2 ORDER BY ts DESC,id LIMIT $3"}).bind(site).bind(since).bind(limit).fetch_all(&self.pool).await?
        } else {
            sqlx::query(if self.kind=="postgresql" {"SELECT e.id,e.site_id,e.ts,COALESCE(k.name,e.kind) AS kind,e.message,COALESCE(NULLIF(e.from_origin,''),host(e.from_ip),'') AS from_origin,COALESCE(NULLIF(e.to_origin,''),host(e.to_ip),'') AS to_origin,e.request_id FROM op_events e LEFT JOIN op_event_kind_catalog k ON k.id=e.kind_code WHERE e.ts >= $1 ORDER BY e.ts DESC,e.id LIMIT $2"} else {"SELECT id,site_id,ts,kind,message,from_origin,to_origin,request_id FROM op_events WHERE ts >= $1 ORDER BY ts DESC,id LIMIT $2"}).bind(since).bind(limit).fetch_all(&self.pool).await?
        };
        rows.iter().map(event_row).collect()
    }
    pub async fn report(&self, site: &str, hours: i64) -> Result<Report> {
        let until = now(); let since = until-hours*3600;
        let bucket_seconds = (hours*3600/120).max(30);
        let rows = sqlx::query(if self.kind=="postgresql" {probe_pg::REPORT} else {"SELECT origin_id, CAST(ts / $1 AS BIGINT)*$1 AS bucket, COUNT(*) AS total, CAST(SUM(ok) AS BIGINT) AS passed, CAST(SUM(eligible) AS BIGINT) AS eligible, CAST(AVG(latency) AS BIGINT) AS avg_ms, MIN(latency) AS min_ms, MAX(latency) AS max_ms FROM op_checks WHERE site_id=$2 AND ts >= $3 AND ts <= $4 GROUP BY origin_id,bucket ORDER BY bucket,origin_id"})
            .bind(bucket_seconds).bind(site).bind(since).bind(until).fetch_all(&self.pool).await?;
        let buckets: Result<Vec<_>> = rows.iter().map(|r| Ok(Bucket { origin_id:r.try_get("origin_id")?, ts:r.try_get("bucket")?, total:r.try_get("total")?, passed:r.try_get("passed")?, eligible:r.try_get("eligible")?, avg_ms:r.try_get("avg_ms")?, min_ms:r.try_get("min_ms")?, max_ms:r.try_get("max_ms")? })).collect();
        let events: Result<Vec<_>> = sqlx::query(if self.kind=="postgresql" {"SELECT e.id,e.site_id,e.ts,COALESCE(k.name,e.kind) AS kind,e.message,COALESCE(NULLIF(e.from_origin,''),host(e.from_ip),'') AS from_origin,COALESCE(NULLIF(e.to_origin,''),host(e.to_ip),'') AS to_origin,e.request_id FROM op_events e LEFT JOIN op_event_kind_catalog k ON k.id=e.kind_code WHERE e.site_id=$1 AND e.ts >= $2 AND e.ts <= $3 ORDER BY e.ts DESC,e.id LIMIT 200"} else {"SELECT id,site_id,ts,kind,message,from_origin,to_origin,request_id FROM op_events WHERE site_id=$1 AND ts >= $2 AND ts <= $3 ORDER BY ts DESC,id LIMIT 200"})
            .bind(site).bind(since).bind(until).fetch_all(&self.pool).await?
            .iter().map(event_row).collect();
        Ok(Report { since,until,bucket_seconds,buckets:buckets?,events:events? })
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
    async fn reclaim_sqlite(&self) -> Result<()> {
        let mut conn=self.pool.acquire().await?;
        let mode:i64=sqlx::query_scalar("PRAGMA auto_vacuum").fetch_one(&mut *conn).await?;
        let free:i64=sqlx::query_scalar("PRAGMA freelist_count").fetch_one(&mut *conn).await?;
        let pages:i64=sqlx::query_scalar("PRAGMA page_count").fetch_one(&mut *conn).await?;
        // Legacy databases need one rebuild to enable incremental reclamation.
        // Defer this until the reusable space is large enough to justify the rebuild.
        if mode==0 && free>=256 && (free>=4096 || free*10>=pages) {
            tracing::info!(free_pages=free,"enabling SQLite incremental vacuum");
            sqlx::query("PRAGMA auto_vacuum=INCREMENTAL").execute(&mut *conn).await?;
            sqlx::query("VACUUM").execute(&mut *conn).await?;
        }
        drop(conn);
        if mode==2 {
            // Bound the work per maintenance pass and release the sole SQLite
            // pool connection between batches so monitor writes can proceed.
            let mut remaining=free.min(32768);
            while remaining>0 {
                let mut conn=self.pool.acquire().await?;
                let before:i64=sqlx::query_scalar("PRAGMA freelist_count").fetch_one(&mut *conn).await?;
                if before==0 { break; }
                sqlx::query("PRAGMA incremental_vacuum(256)").execute(&mut *conn).await?;
                let after:i64=sqlx::query_scalar("PRAGMA freelist_count").fetch_one(&mut *conn).await?;
                drop(conn);
                let reclaimed=before-after;
                if reclaimed<=0 { break; }
                remaining-=reclaimed;
                if remaining>0 && after>0 { tokio::time::sleep(Duration::from_millis(10)).await; }
            }
        }
        // Incremental vacuum updates the logical database size in WAL mode.
        // Checkpoint the WAL to return the space to the filesystem.
        let row=sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").fetch_one(&self.pool).await?;
        if row.try_get::<i64,_>(0)?!=0 {
            tracing::warn!("SQLite WAL checkpoint busy; retrying during the next maintenance pass");
        }
        Ok(())
    }
    pub async fn prune(&self) -> Result<()> {
        let cutoff=now()-self.retention().await?*86400;
        let (checks,events)=if self.kind=="sqlite" {
            (
                "DELETE FROM op_checks WHERE (site_id,origin_id,ts) IN (SELECT site_id,origin_id,ts FROM op_checks WHERE ts < $1 ORDER BY ts LIMIT $2)",
                "DELETE FROM op_events WHERE id IN (SELECT id FROM op_events WHERE ts < $1 ORDER BY ts LIMIT $2)",
            )
        } else {
            // Checks may be a hypertable: CTIDs can repeat across chunks.
            // The outer timestamp predicate also lets DELETE prune recent chunks.
            // Events remain a plain PostgreSQL table.
            (
                probe_pg::PRUNE,
                "DELETE FROM op_events WHERE ctid = ANY(ARRAY(SELECT ctid FROM op_events WHERE ts < $1 ORDER BY ts LIMIT $2))",
            )
        };
        let checks=self.prune_rows(checks,cutoff).await?;
        let events=self.prune_rows(events,cutoff).await?;
        if checks>0 || events>0 { tracing::info!(checks,events,"expired monitoring history deleted"); }
        // Run even when no history expired: site deletion and the notification
        // worker also release space, and a previous checkpoint may have been busy.
        if self.kind=="sqlite" {
            self.reclaim_sqlite().await.context("SQLite space reclamation failed")?;
        } else {
            sqlx::raw_sql("VACUUM (ANALYZE, SKIP_LOCKED) op_checks, op_events, op_notification_outbox")
                .execute(&self.pool).await.context("PostgreSQL space reclamation failed")?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[tokio::test]
#[ignore = "requires three empty isolated PostgreSQL fixture databases"]
async fn timescaledb_mandatory_postgres_bootstrap_contract() {
    use std::env::var;
    sqlx::any::install_default_drivers();
    let plain_url = var("ORIGINPILOT_FIXTURE_PLAIN").unwrap();
    let fresh_url = var("ORIGINPILOT_FIXTURE_FRESH").unwrap();
    let legacy_url = var("ORIGINPILOT_FIXTURE_LEGACY").unwrap();
    let plain = AnyPoolOptions::new().max_connections(1).connect(&plain_url).await.unwrap();
    let fresh = AnyPoolOptions::new().max_connections(1).connect(&fresh_url).await.unwrap();
    let legacy = AnyPoolOptions::new().max_connections(1).connect(&legacy_url).await.unwrap();
    for (pool, name) in [(&plain, "op_ts_plain"), (&fresh, "op_ts_fresh"), (&legacy, "op_ts_legacy")] {
        let db: String = sqlx::query_scalar("SELECT current_database()::text").fetch_one(pool).await.unwrap();
        assert_eq!(db, name, "refusing nonfixture database");
        let empty: bool = sqlx::query_scalar("SELECT to_regclass('public.op_checks') IS NULL")
            .fetch_one(pool).await.unwrap();
        assert!(empty, "refusing nonempty fixture");
    }
    let err = Db::connect("postgresql", &plain_url).await.err().expect("ordinary PostgreSQL rejected");
    assert!(format!("{err:#}").contains("requires the TimescaleDB extension"));
    let untouched: bool = sqlx::query_scalar("SELECT to_regclass('public.op_schema_version') IS NULL")
        .fetch_one(&plain).await.unwrap();
    assert!(untouched);

    let fresh_db = Db::connect("postgresql", &fresh_url).await.expect("fresh TimescaleDB bootstrap");
    let mut tx = fresh_db.pool.begin().await.unwrap();
    timescale_check_dimension(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    assert!(Db::connect("postgresql", &fresh_url).await.is_ok(), "repeat startup");

    sqlx::raw_sql(include_str!("schema.sql")).execute(&legacy).await.unwrap();
    sqlx::raw_sql("CREATE TABLE op_schema_version(id bigint PRIMARY KEY,version bigint NOT NULL);
        INSERT INTO op_schema_version VALUES(1,7);
        INSERT INTO op_sites VALUES('a','r:a','{}','{}','{}',100);
        INSERT INTO op_sites VALUES('b','r:b','{}','{}','{}',100);
        INSERT INTO op_checks VALUES('a','@public',100,1,1,17,200,''),('a','@public',86500,0,1,35,502,'HTTP 502；所有切换条件均满足'),
          ('b','@public',100,0,0,35,0,repeat('warning ',200));
        INSERT INTO op_events VALUES
          ('e1','a',100,'ddns_confirmed','ok','192.0.2.21','2001:db8::2',''),
          ('e2','a',110,'future_kind','untouched','192.0.2.22','candidate.example','');")
        .execute(&legacy).await.unwrap();
    let err = Db::connect("postgresql", &legacy_url).await.err().expect("legacy table must not auto-convert");
    assert!(format!("{err:#}").contains("must be a TimescaleDB hypertable"));
    let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM op_checks").fetch_one(&legacy).await.unwrap();
    assert_eq!(before, 3);
    sqlx::raw_sql("BEGIN;
        LOCK TABLE public.op_sites IN SHARE ROW EXCLUSIVE MODE;
        SELECT create_hypertable('public.op_checks'::regclass, by_range('ts',86400::bigint),
            if_not_exists=>TRUE, migrate_data=>TRUE, create_default_indexes=>FALSE)::text;
        COMMIT;").execute(&legacy).await.unwrap();
    let v7 = Db::connect("postgresql", &legacy_url).await.err().expect("v7 hypertable must remain unchanged at startup");
    assert!(format!("{v7:#}").contains("typed storage migrations"));
    let mut migration = legacy.begin().await.unwrap();
    sqlx::raw_sql(include_str!("migrations/008_probe_storage_pg.sql")).execute(&mut *migration).await.unwrap();
    sqlx::raw_sql(include_str!("migrations/009_event_storage_pg.sql")).execute(&mut *migration).await.unwrap();
    migration.commit().await.unwrap();
    let migrated = Db::connect("postgresql", &legacy_url).await.expect("explicitly converted database");
    let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM op_checks").fetch_one(&migrated.pool).await.unwrap();
    assert_eq!(after, before);
    let typed_samples: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM op_checks_readable WHERE site_id='b' AND NOT ok AND NOT eligible AND status_code=0 AND detail=repeat('warning ',200)")
        .fetch_one(&migrated.pool).await.unwrap();
    assert_eq!(typed_samples, 1);
    let compact_http:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks c JOIN op_probe_series p ON p.id=c.series_id JOIN op_checks_readable r ON (r.site_id,r.origin_id,r.ts)=(p.site_id,p.origin_id,c.ts) WHERE c.ts=86500 AND c.status_code=502 AND c.diagnostic_template=3 AND c.diagnostic_raw IS NULL AND c.diagnostic_id IS NULL AND r.detail='HTTP 502；所有切换条件均满足'")
        .fetch_one(&migrated.pool).await.unwrap();
    assert_eq!(compact_http,1);
    let typed_events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM op_events_readable WHERE
        (id='e1' AND kind='ddns_confirmed' AND from_ip=inet '192.0.2.21' AND to_ip=inet '2001:db8::2')
        OR (id='e2' AND kind='future_kind' AND from_ip IS NULL AND from_origin='192.0.2.22' AND to_origin='candidate.example')")
        .fetch_one(&migrated.pool).await.unwrap();
    assert_eq!(typed_events, 2);
    let wrong_writes: i64=sqlx::query_scalar("SELECT count(*) FROM information_schema.views
        WHERE table_schema='public' AND table_name IN ('op_checks_readable','op_events_readable')
        AND (is_updatable<>'NO' OR is_insertable_into<>'NO')").fetch_one(&migrated.pool).await.unwrap();
    assert_eq!(wrong_writes, 0);
    let mut sample_tx=migrated.pool.begin().await.unwrap();
    let current_ts=now();
    let sample = |status_code, detail: &str| Sample { ts: current_ts, ok: false, eligible: true, latency: 18, status_code, detail: detail.into(), conditions: Vec::new() };
    probe_pg::commit_checks(&mut sample_tx, "a", &[("@public".into(),sample(0,"unknown-transport")),("@public".into(),sample(503,"ignored duplicate"))]).await.unwrap();
    sample_tx.commit().await.unwrap();
    let matched: i64=sqlx::query_scalar("SELECT count(*) FROM op_checks_readable WHERE site_id='a'
        AND ts=$1 AND status_code=0 AND NOT ok AND eligible AND detail='unknown-transport'")
        .bind(current_ts).fetch_one(&migrated.pool).await.unwrap();
    assert_eq!(matched,1);
}


#[cfg(test)]
#[tokio::test]
#[ignore = "requires the empty op_ts_fresh TimescaleDB fixture"]
async fn timescaledb_reports_during_probe_retention() {
    sqlx::any::install_default_drivers();
    let url = std::env::var("ORIGINPILOT_FIXTURE_FRESH").unwrap();
    let db = Db::connect("postgresql", &url).await.unwrap();
    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&db.pool).await.unwrap();
    assert_eq!(database, "op_ts_fresh");
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM op_sites")
        .fetch_one(&db.pool).await.unwrap();
    assert_eq!(existing, 0, "only run on an empty application fixture");
    sqlx::query("INSERT INTO op_sites VALUES('load','r:load','{}','{}','{}',$1)")
        .bind(now()).execute(&db.pool).await.unwrap();
    let series: i64 = sqlx::query_scalar("INSERT INTO op_probe_series(site_id,origin_id) VALUES ('load','@public') RETURNING id::BIGINT")
        .fetch_one(&db.pool).await.unwrap();
    let diagnostic: i64 = sqlx::query_scalar("INSERT INTO op_probe_diagnostic(value) VALUES ('') RETURNING id::BIGINT")
        .fetch_one(&db.pool).await.unwrap();
    for cutoff in [now()-12000, now()-86400*60] {
        sqlx::query("INSERT INTO op_checks(series_id,ts,ok,eligible,latency,status_code,diagnostic_id)
            SELECT $2::INTEGER,$1+i,TRUE,TRUE,20,200,$3::INTEGER FROM generate_series(1,12000) i")
            .bind(cutoff).bind(series).bind(diagnostic).execute(&db.pool).await.unwrap();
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
    sqlx::any::install_default_drivers();
    let plain_url = std::env::var("ORIGINPILOT_FIXTURE_PLAIN").unwrap();
    let pool = AnyPoolOptions::new().max_connections(1).connect(&plain_url).await.unwrap();
    let db: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(db, "op_ts_plain");
    let name = "op_ts_missing_never_created";
    let missing = || sqlx::query_scalar::<_, bool>("SELECT NOT EXISTS (SELECT 1 FROM pg_database WHERE datname=$1)")
        .bind(name).fetch_one(&pool);
    assert!(missing().await.unwrap());
    let mut url: url::Url = plain_url.parse().unwrap();
    url.set_path(&format!("/{name}"));
    let err = Db::connect("postgresql", url.as_str()).await.err().expect("missing database rejected");
    assert!(format!("{err:#}").contains("provision the database and install TimescaleDB"));
    assert!(missing().await.unwrap());
}
