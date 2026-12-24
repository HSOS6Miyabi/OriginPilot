mod db;
mod engine;
mod model;
mod providers;
mod notifications;
mod accounts;
mod ddns;
mod features;
mod history;
mod dashboard_updates;
mod diagnostic;
use accounts::{auth,authorize,cookie,require_admin};
use anyhow::{anyhow,Context,Result};
macro_rules! ensure { ($cond:expr,$msg:literal) => { if !$cond { return Err(anyhow!($msg).into()); } }; }
mod read_api;
use argon2::{password_hash::{PasswordHasher,SaltString},Argon2};
use axum::{extract::{Path,Query,State,DefaultBodyLimit},http::{HeaderMap,HeaderValue,StatusCode},response::{Html,IntoResponse,Response},routing::{get,post,put},Json,Router};
use db::{Db,Vault};
use fs2::FileExt;
use model::*;
use rand::{rngs::OsRng,RngCore};
use serde::Deserialize;
use serde_json::{json,Value};
use sqlx::{PgPool};
use std::{collections::HashMap,fs::{self,OpenOptions},path::PathBuf,sync::Arc};
use subtle::ConstantTimeEq;
use std::time::Duration;
use tokio::sync::{Mutex,RwLock,Semaphore};

pub struct App {
    db:RwLock<Option<Db>>, bootstrap:PgPool, vault:Vault, data:PathBuf,
    prepared_db:Db,
    setup_token:Mutex<String>, setup_lock:Mutex<()>, password:RwLock<String>,
    login_attempts:Mutex<HashMap<String,(i64,u32)>>,
    registration_attempts:Mutex<(i64,u32)>, account_lock:Mutex<()>, password_permits:Arc<Semaphore>, site_creation_lock:Mutex<()>, manual_probe_permits:Semaphore,
    locks:Mutex<HashMap<String,std::sync::Weak<Mutex<()>>>>, account_gates:Mutex<HashMap<String,std::sync::Weak<RwLock<()>>>>, prober:engine::Prober,
    cloud_client:reqwest::Client, cloud_permits:Semaphore,
    notification_lock:Mutex<()>,
    notification_wake:tokio::sync::Notify,
    updates:dashboard_updates::Updates,
}
impl App {
    async fn account_gate(&self,user:&str)->Arc<RwLock<()>>{
        let mut gates=self.account_gates.lock().await;
        if let Some(gate)=gates.get(user).and_then(std::sync::Weak::upgrade){return gate;}
        gates.retain(|_,gate|gate.strong_count()>0);
        let gate=Arc::new(RwLock::new(()));
        gates.insert(user.to_owned(),Arc::downgrade(&gate));
        gate
    }
    async fn site_lock(&self,id:&str)->Arc<Mutex<()>> {
        let mut locks=self.locks.lock().await;
        if let Some(lock)=locks.get(id).and_then(std::sync::Weak::upgrade){return lock;}
        locks.retain(|_,lock|lock.strong_count()>0);
        let lock=Arc::new(Mutex::new(()));locks.insert(id.to_owned(),Arc::downgrade(&lock));lock
    }
    async fn database(&self)->Result<Db,ApiError>{self.db.read().await.clone().ok_or_else(||ApiError(StatusCode::CONFLICT,"请先完成初始化".into()))}
}
#[derive(Debug)]
struct ApiError(StatusCode,String);
impl From<anyhow::Error> for ApiError {fn from(e:anyhow::Error)->Self { if let Some(sql)=e.downcast_ref::<sqlx::Error>(){if sql.as_database_error().is_some_and(|d|d.is_unique_violation()){return Self(StatusCode::CONFLICT,"云资源已由一个站点管理".into());}let(category,sqlstate)=db::database_log_fields(sql);tracing::warn!(category,sqlstate=?sqlstate,"database operation failed");return Self(StatusCode::INTERNAL_SERVER_ERROR,"数据库操作失败".into());}Self(StatusCode::BAD_REQUEST,e.to_string()) }}
impl From<sqlx::Error> for ApiError {fn from(e:sqlx::Error)->Self {let(category,sqlstate)=db::database_log_fields(&e);tracing::warn!(category,sqlstate=?sqlstate,"database operation failed");Self(StatusCode::INTERNAL_SERVER_ERROR,"数据库操作失败".into())}}
impl IntoResponse for ApiError {fn into_response(self)->Response{(self.0,Json(json!({"error":self.1}))).into_response()}}
type Api<T=Value>=Result<Json<T>,ApiError>;
fn token()->String{let mut b=[0u8;32];OsRng.fill_bytes(&mut b);hex::encode(b)}
fn constant_eq(a:&str,b:&str)->bool {a.as_bytes().ct_eq(b.as_bytes()).into()}
fn csrf(h:&HeaderMap)->Result<(),ApiError>{if h.get("x-originpilot-request").and_then(|v|v.to_str().ok())!=Some("1"){return Err(ApiError(StatusCode::FORBIDDEN,"请求校验失败".into()))}Ok(())}
fn session_id(h:&HeaderMap)->Option<&str>{h.get("cookie")?.to_str().ok()?.split(';').find_map(|c|c.trim().strip_prefix("op_session="))}
async fn status(State(a):State<Arc<App>>,h:HeaderMap)->Api {
    let initialized=a.db.read().await.is_some();
    let user=match auth(&a,&h).await {
        Ok(name)=>Some(name),
        Err(ApiError(StatusCode::UNAUTHORIZED|StatusCode::FORBIDDEN,_))=>None,
        Err(error)=>return Err(error),
    };
    Ok(Json(json!({"initialized":initialized,"authenticated":user.is_some(),"username":user.as_deref().map(accounts::display_name),"build":option_env!("OP_BUILD_REF").or(option_env!("GITHUB_SHA")),"version":env!("CARGO_PKG_VERSION"),"environment_database":"postgresql","registration_enabled":initialized&&accounts::registration_enabled(&a).await?,"features":features::snapshot()})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct Setup{token:String,password:String}
async fn hash_password(password:String)->Result<String>{hash_password_with_permit(password,None).await}
async fn hash_password_with_permit(password:String,permit:Option<tokio::sync::OwnedSemaphorePermit>)->Result<String>{
    anyhow::ensure!((12..=256).contains(&password.len()),"密码须为 12–256 字节");
    tokio::task::spawn_blocking(move||{let _permit=permit;Argon2::default().hash_password(password.as_bytes(),&SaltString::generate(&mut OsRng)).map(|h|h.to_string()).map_err(|_|anyhow!("无法创建密码哈希"))}).await.context("密码处理失败")?
}
fn environment_database()->Result<String>{
    let direct=std::env::var("ORIGINPILOT_DATABASE_URL");
    let file=std::env::var_os("ORIGINPILOT_DATABASE_URL_FILE");
    let url=match (direct,file) {
        (Ok(url),None)=>url,
        (Err(std::env::VarError::NotPresent),Some(path))=>{
            fs::read_to_string(path).map_err(|_|anyhow!("无法读取 TimescaleDB 连接配置文件"))?.trim().to_owned()
        }
        (Err(std::env::VarError::NotPresent),None)=>return Err(anyhow!("必须配置 ORIGINPILOT_DATABASE_URL_FILE 或 ORIGINPILOT_DATABASE_URL")),
        _=>return Err(anyhow!("TimescaleDB 连接配置不唯一或编码无效")),
    };
    db::require_postgres_url(&url)?;
    Ok(url)
}
async fn setup(State(a):State<Arc<App>>,h:HeaderMap,Json(i):Json<Setup>)->Result<Response,ApiError>{csrf(&h)?;let _g=a.setup_lock.lock().await;if a.db.read().await.is_some(){return Err(ApiError(StatusCode::CONFLICT,"已完成初始化".into()))}
    if !constant_eq(&i.token,a.setup_token.lock().await.as_str()){return Err(ApiError(StatusCode::FORBIDDEN,"初始化令牌无效".into()))}ensure!((12..=256).contains(&i.password.len()),"管理员密码须为 12–256 字节");
    let db=a.prepared_db.clone();
    let hash=hash_password(i.password).await?;
    let inserted=sqlx::query("INSERT INTO op_auth_admin(id,password_hash) VALUES(1,$1) ON CONFLICT(id) DO NOTHING")
        .bind(&hash).execute(&a.bootstrap).await?;
    if inserted.rows_affected()!=1{return Err(ApiError(StatusCode::CONFLICT,"已完成初始化".into()))}
    *a.password.write().await=hash.clone();*a.db.write().await=Some(db);a.setup_token.lock().await.clear();drop(_g);
    let path=a.data.join("setup-token");let _=tokio::task::spawn_blocking(move||fs::remove_file(path)).await;
    a.notification_wake.notify_one();
    cookie(&a,&h,"admin",&hash,false).await
}
async fn overview(State(a):State<Arc<App>>,h:HeaderMap)->Api {
    let (user,_account)=authorize(&a,&h).await?;let d=a.database().await?;
    let as_of=now();
    let inventory=d.inventory_owned(&user).await?;
    Ok(Json(json!({"sites":inventory.sites,"unavailable_sites":inventory.unavailable,"as_of":as_of,"metrics":d.metrics_owned_since(&user,as_of-86400).await?,"events":d.events_owned(&user,as_of-86400,50).await?,"database":"postgresql","environment_database":true,"retention_days":d.retention().await?,"username":accounts::display_name(&user),"is_admin":user=="admin","features":features::snapshot()})))
}
async fn ddns_interfaces(State(a): State<Arc<App>>, h: HeaderMap) -> Result<Response, ApiError> {
    require_admin(&a, &h).await?;
    if !features::enabled("ddns") {
        return Err(ApiError(StatusCode::FORBIDDEN, "动态 DNS 功能已禁用".into()));
    }
    let unavailable = || ApiError(StatusCode::SERVICE_UNAVAILABLE, "暂时无法读取本地网卡地址".into());
    let interfaces = tokio::task::spawn_blocking(ddns::local_interfaces).await
        .map_err(|_| unavailable())?.map_err(|_| unavailable())?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"))],
        Json(json!({"scope": "process", "interfaces": interfaces})),
    ).into_response())
}
fn site_not_found()->ApiError {ApiError(StatusCode::NOT_FOUND,"站点不存在".into())}
async fn owned_site(d:&Db,id:&str,user:&str)->Result<(Site,String),ApiError>{
    d.get_owned(id,user).await?.ok_or_else(site_not_found)
}
fn validate_user_config(user:&str,cfg:&Config)->Result<()>{
    features::require_config(cfg)?;
    if user=="admin"{return Ok(())}
    anyhow::ensure!(cfg.mode!=Mode::Ddns,"DDNS 仅供管理员使用");
    anyhow::ensure!(cfg.interval>=30,"普通用户的检查间隔至少为 30 秒");
    let origins:Vec<_>=cfg.origins.iter().flat_map(|o|if cfg.origin_mode.grouped(){o.members.as_slice()}else{std::slice::from_ref(o)}).collect();
    anyhow::ensure!(origins.len()<=16,"普通用户每个站点最多检查 16 个源站");
    for origin in origins{
        let url=url::Url::parse(&origin.health_url)?;
        anyhow::ensure!(matches!(url.port_or_known_default(),Some(80|443)),"普通用户仅可使用 HTTP/HTTPS 标准端口");
        let target=origin.connection_target(&url)?;
        if let Ok(ip)=target.parse(){anyhow::ensure!(engine::public_probe_ip(ip),"普通用户仅可检查公网地址");}
    }
    if !cfg.public_url.is_empty(){
        let url=url::Url::parse(&cfg.public_url)?;
        anyhow::ensure!(matches!(url.port_or_known_default(),Some(80|443)),"普通用户仅可使用 HTTP/HTTPS 标准端口");
        let target=if cfg.public_target.is_empty(){url_host(&url)?}else{cfg.public_target.clone()};
        if let Ok(ip)=target.parse(){anyhow::ensure!(engine::public_probe_ip(ip),"普通用户仅可检查公网地址");}
    }
    Ok(())
}
fn credentials(i:&SiteInput,old:Option<Credentials>)->Result<Credentials>{
    if i.config.provider==Provider::Standalone{ensure!(i.access_id.is_empty()&&i.secret_key.is_empty(),"纯监视不接受云凭据");return Ok(Credentials::default())}
    if i.access_id.is_empty()&&i.secret_key.is_empty(){return Ok(old.unwrap_or_default())}
    let c=Credentials{access_id:if i.config.provider.token_auth(){String::new()}else{i.access_id.trim().into()},secret_key:i.secret_key.clone()};
    c.validate_for(i.config.provider)?;Ok(c)
}
async fn dns_scope_lock(a:&App,cfg:&Config)->Option<tokio::sync::OwnedMutexGuard<()>>{
    let scope=cfg.dns_write_scope()?;
    Some(a.site_lock(&format!("dns-scope:{scope}")).await.lock_owned().await)
}
async fn save_new(State(a):State<Arc<App>>,h:HeaderMap,Json(mut i):Json<SiteInput>)->Api{let (user,_account)=authorize(&a,&h).await?;csrf(&h)?;let d=a.database().await?;let c=credentials(&i,None)?;i.config.validate(&c)?;validate_user_config(&user,&i.config)?;
    if !i.config.representative.is_empty(){
        let (rep,_)=owned_site(&d,&i.config.representative,&user).await?;
        ensure!(engine::compatible(&i.config,&rep.config),"请选择同一账户下已启用、源站和检查间隔相同的独立代表网站");
    }
    let _scope=dns_scope_lock(&a,&i.config).await;let runtime=engine::verify_enrollment(&a,&i.config,&c,None).await?;let id=id();let secret=if c.secret_key.is_empty(){String::new()}else{a.vault.encode_credentials(&id,&c)?};let s=Site{id:id.clone(),config:i.config,runtime,has_credentials:!secret.is_empty()};let _guard=a.site_creation_lock.lock().await;ensure!(user=="admin"||d.count_owned(&user).await?<16,"普通用户最多创建 16 个站点");d.create_owned(&s,&secret,&user).await?;Ok(Json(json!({"id":id})))}
async fn save_existing(State(a):State<Arc<App>>,h:HeaderMap,Path(id):Path<String>,Json(mut i):Json<SiteInput>)->Api{let (user,_account)=authorize(&a,&h).await?;csrf(&h)?;let d=a.database().await?;if d.owner(&id).await?.as_deref()!=Some(user.as_str()){return Err(site_not_found());}let lock=a.site_lock(&id).await;let _g=lock.lock().await;let (s,secret)=owned_site(&d,&id,&user).await?;ensure!(i.config.representative!=id,"代表网站自身应选择独立检查");ensure!(s.runtime.pending.is_none(),"正在确认云端切换，请稍后修改");
    if s.config.provider==Provider::Standalone||i.config.provider==Provider::Standalone{
        ensure!(s.config.provider==Provider::Standalone&&i.config.provider==Provider::Standalone,"纯监视与云管理实例不能直接转换");
        ensure!(s.config.domain==i.config.domain,"纯监视保留原站点域名");
        let c=credentials(&i,None)?;i.config.validate(&c)?;validate_user_config(&user,&i.config)?;
        let runtime=engine::verify_enrollment(&a,&i.config,&c,Some((&s.config,&s.runtime))).await?;
        d.update_standalone(&Site{id:id.clone(),config:i.config,runtime,has_credentials:false}).await?;
        return Ok(Json(json!({"id":id})))
    }
    let old=if secret.is_empty()||s.config.provider!=i.config.provider{None}else{Some(a.vault.decode_credentials(&id,&secret)?)};let c=credentials(&i,old)?;i.config.validate(&c)?;validate_user_config(&user,&i.config)?;
    if !i.config.representative.is_empty(){
        let (rep,_)=owned_site(&d,&i.config.representative,&user).await?;
        ensure!(engine::compatible(&i.config,&rep.config),"请选择同一账户下已启用、源站和检查间隔相同的独立代表网站");
    }
    let _scope=dns_scope_lock(&a,&i.config).await;let runtime=engine::verify_enrollment(&a,&i.config,&c,Some((&s.config,&s.runtime))).await?;let secret=if c.secret_key.is_empty(){String::new()}else{a.vault.encode_credentials(&id,&c)?};d.update(&Site{id:id.clone(),config:i.config,runtime,has_credentials:!secret.is_empty()},&secret).await?;Ok(Json(json!({"id":id})))}
#[derive(Deserialize)]struct Enable{enabled:bool}
async fn enable(State(a):State<Arc<App>>,h:HeaderMap,Path(id):Path<String>,Json(i):Json<Enable>)->Api{
    let (user,_account)=authorize(&a,&h).await?;csrf(&h)?;
    let d=a.database().await?;if d.owner(&id).await?.as_deref()!=Some(user.as_str()){return Err(site_not_found());}
    let lock=a.site_lock(&id).await;let _g=lock.lock().await;
    let (mut s,secret)=owned_site(&d,&id,&user).await?;
    if i.enabled{features::require_config(&s.config)?;}
    if s.config.enabled!=i.enabled {
        s.config.enabled=i.enabled;
        if i.enabled{s.runtime.reset_observations();}else{s.runtime.status="paused".into();}
        if s.config.provider==Provider::Standalone{d.toggle_standalone(&s).await?;}else{d.update(&s,&secret).await?;}
    }
    Ok(Json(json!({"enabled":s.config.enabled})))
}
async fn probe_now(State(a):State<Arc<App>>,h:HeaderMap,Path(id):Path<String>)->Api{
    let (user,_account)=authorize(&a,&h).await?;csrf(&h)?;
    let d=a.database().await?;let (s,_)=owned_site(&d,&id,&user).await?;
    features::require_config(&s.config)?;
    let _guard=if user=="admin"&&s.config.mode!=Mode::Ddns{None}else{Some(a.manual_probe_permits.try_acquire().map_err(|_|ApiError(StatusCode::TOO_MANY_REQUESTS,"检查请求过多，请稍后重试".into()))?)};
    if s.config.mode==Mode::Ddns{
        ensure!(user=="admin","DDNS 仅供管理员使用");
        features::require_config(&s.config)?;
        let started=std::time::Instant::now();
        let result=ddns::resolve(s.config.ddns.as_ref().ok_or_else(||anyhow!("DDNS 配置缺失"))?,s.config.timeout).await;
        let ok=result.is_ok();
        let sample=Sample{ts:now(),ok,eligible:!ok,latency:started.elapsed().as_millis() as i64,detail:match result{Ok(ip)=>ip.to_string(),Err(e)=>e.to_string()},..Default::default()};
        return Ok(Json(json!({"origins":[{"id":"@ddns","name":"DDNS 地址获取","sample":sample}]})));
    }
    let prober=a.prober.for_owner(&user);
    let results=prober.check_candidates(&s.config).await;
    let rows:Vec<_>=results.iter().map(|(o,sample)|json!({"id":o.id,"name":o.name,"sample":sample})).collect();
    Ok(Json(json!({"origins":rows})))
}
async fn discover(State(a):State<Arc<App>>,h:HeaderMap,Json(i):Json<providers::DiscoverInput>)->Api {
    let (user,_account)=authorize(&a,&h).await?;csrf(&h)?;
    ensure!(i.provider!=Provider::Standalone,"纯监视不发现云端资源");
    let c=if i.access_id.is_empty()&&i.secret_key.is_empty()&&!i.site_id.is_empty(){
        let d=a.database().await?;let (s,secret)=owned_site(&d,&i.site_id,&user).await?;
        ensure!(s.config.provider==i.provider&&!secret.is_empty(),"请填写对应平台的访问凭据");
        a.vault.decode_credentials(&i.site_id,&secret)?
    }else{Credentials{access_id:if i.provider.token_auth(){String::new()}else{i.access_id.trim().into()},secret_key:i.secret_key.clone()}};
    let _permit=a.cloud_permits.acquire().await.map_err(|_|anyhow!("服务正在停止"))?;
    Ok(Json(providers::discover(&a.cloud_client,&i,&c).await?))
}
async fn remove(State(a):State<Arc<App>>,h:HeaderMap,Path(id):Path<String>)->Api{let (user,_account)=authorize(&a,&h).await?;csrf(&h)?;let d=a.database().await?;if d.owner(&id).await?.as_deref()!=Some(user.as_str()){return Err(site_not_found());}let lock=a.site_lock(&id).await;let _g=lock.lock().await;let (s,_)=owned_site(&d,&id,&user).await?;ensure!(s.runtime.pending.is_none(),"正在确认云端切换，请稍后删除");d.delete(&id).await?;Ok(Json(json!({"ok":true})))}
async fn verify(State(a):State<Arc<App>>,h:HeaderMap,Path(id):Path<String>)->Api{let (user,_account)=authorize(&a,&h).await?;csrf(&h)?;let d=a.database().await?;let (s,secret)=owned_site(&d,&id,&user).await?;ensure!(s.config.provider!=Provider::Standalone,"纯监视不查询云端");ensure!(!secret.is_empty(),"尚未配置云平台凭据");let c=a.vault.decode_credentials(&id,&secret)?;let cfg=engine::effective_config(&s.config,&s.runtime);match engine::verify_target(&a,&cfg,&c).await?{engine::VerifiedTarget::Found{record_id,observed:obs}=>Ok(Json(json!({"exists":true,"record_id":record_id,"target":obs.target,"record_type":obs.record_type,"request_id":obs.request_id,"managed":cfg.mode==Mode::Ddns||cfg.by_target(&obs.target).is_some()}))),engine::VerifiedTarget::DnsAbsent=>Ok(Json(json!({"exists":false,"target":"","record_type":cfg.dns_type(),"request_id":"","managed":false})))}}
async fn report(State(a):State<Arc<App>>,h:HeaderMap,Path(id):Path<String>,Query(r):Query<history::ReportWindow>)->Api<db::Report>{
    let (user,_account)=authorize(&a,&h).await?;let (span,bucket)=r.span_and_bucket(now())?;let d=a.database().await?;
    if d.owner(&id).await?.as_deref()!=Some(user.as_str()){return Err(site_not_found());}
    Ok(Json(d.report_between_with_bucket(&id,span.from,span.until,bucket).await?))
}
#[derive(Deserialize)]struct Retention{days:i64}
async fn retention(State(a):State<Arc<App>>,h:HeaderMap,Json(i):Json<Retention>)->Api{require_admin(&a,&h).await?;csrf(&h)?;a.database().await?.set_retention(i.days).await?;Ok(Json(json!({"ok":true})))}
async fn home()->Html<&'static str>{Html(include_str!("../web/index.html"))}
async fn theme_js()->impl IntoResponse{([("content-type","text/javascript; charset=utf-8")],include_str!("../web/theme.js"))}
async fn js()->impl IntoResponse{([("content-type","text/javascript; charset=utf-8")],include_str!("../web/app.js"))}
async fn css()->impl IntoResponse{([("content-type","text/css; charset=utf-8")],include_str!("../web/style.css"))}
async fn headers(req:axum::extract::Request,next:axum::middleware::Next)->Response{let mut r=next.run(req).await;let h=r.headers_mut();h.insert("cache-control",HeaderValue::from_static("no-store"));h.insert("x-content-type-options",HeaderValue::from_static("nosniff"));h.insert("x-frame-options",HeaderValue::from_static("DENY"));h.insert("referrer-policy",HeaderValue::from_static("no-referrer"));h.insert("content-security-policy",HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"));r}
fn private_file(path:&std::path::Path,bytes:&[u8])->Result<()> {use std::io::Write;let mut o=OpenOptions::new();o.write(true).create_new(true);#[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;o.mode(0o600);}let mut f=o.open(path)?;f.write_all(bytes)?;f.sync_all()?;Ok(())}
#[tokio::main]async fn main()->Result<()> {
    let (logger,diagnostics)=diagnostic::console()?;
    tracing_subscriber::fmt().with_writer(logger).try_init().map_err(|e|anyhow!("初始化诊断日志失败: {e}"))?;features::init()?;let data=PathBuf::from(std::env::var("ORIGINPILOT_DATA").unwrap_or_else(|_|"./data".into()));fs::create_dir_all(&data)?;let data=data.canonicalize()?;
    let lock=OpenOptions::new().create(true).read(true).write(true).open(data.join("instance.lock"))?;lock.try_lock_exclusive().context("数据目录已由另一个实例使用")?;
    let url=environment_database()?;
    use sqlx::Connection;
    let options=url.parse::<sqlx::postgres::PgConnectOptions>()?.application_name("originpilot-scheduler-lease");
    let mut lease=sqlx::PgConnection::connect_with(&options).await.context("无法连接到监视数据库")?;
    let leader=sqlx::query_scalar::<_,bool>("SELECT pg_try_advisory_lock(418027310215)").fetch_one(&mut lease).await?;
    let prepared_db=Db::connect(&url).await?;
    let bootstrap=prepared_db.pool.clone();
    accounts::configure_admin(&bootstrap).await?;
    let row:Option<String>=sqlx::query_scalar("SELECT password_hash FROM op_auth_admin WHERE id=1")
        .fetch_optional(&bootstrap).await?;
    let known_data:bool=sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM op_sites)")
        .fetch_one(&bootstrap).await?;
    if row.is_none() {
        anyhow::ensure!(leader,"已有进程正在初始化数据库");
        anyhow::ensure!(!known_data && !data.join("installation.sqlite").exists() && !data.join("monitor.sqlite").exists(),
            "未迁移的既有数据：请先离线导入 OriginPilot 安装账户、配置与会话，不可重新初始化");
    }
    let keypath=data.join("master.key");
    if !keypath.exists(){
        anyhow::ensure!(row.is_none() && !known_data,"既有安装缺少 master.key；拒绝生成新密钥");
        let mut key=[0;32]; OsRng.fill_bytes(&mut key); private_file(&keypath,&key)?;
    }
    let vault=Vault::new(&fs::read(keypath)?)?;
    if leader { features::load(&bootstrap).await?; } else { features::refresh(&bootstrap).await?; }
    let (database,password,setup_token)=if let Some(hash)=row {
        if leader {prepared_db.reset_runtime().await?;}
        (Some(prepared_db.clone()),hash,String::new())
    }else if let Ok(password)=std::env::var("ORIGINPILOT_ADMIN_PASSWORD"){
        let hash=hash_password(password).await?;
        let inserted=sqlx::query("INSERT INTO op_auth_admin(id,password_hash) VALUES(1,$1) ON CONFLICT(id) DO NOTHING")
            .bind(&hash).execute(&bootstrap).await?;
        anyhow::ensure!(inserted.rows_affected()==1,"已有进程完成初始化");
        let _=fs::remove_file(data.join("setup-token"));
        (Some(prepared_db.clone()),hash,String::new())
    }else{
        let path=data.join("setup-token");
        if !path.exists(){private_file(&path,token().as_bytes())?;}
        let value=fs::read_to_string(path)?;
        tracing::info!("初始化令牌已保存于数据目录的 setup-token 文件");
        (None,String::new(),value)
    };
    let app=Arc::new(App{db:RwLock::new(database),bootstrap,vault,data,prepared_db,setup_token:Mutex::new(setup_token),setup_lock:Mutex::new(()),password:RwLock::new(password),login_attempts:Mutex::new(HashMap::new()),registration_attempts:Mutex::new((0,0)),account_lock:Mutex::new(()),password_permits:Arc::new(Semaphore::new(4)),site_creation_lock:Mutex::new(()),manual_probe_permits:Semaphore::new(2),locks:Mutex::new(HashMap::new()),account_gates:Mutex::new(HashMap::new()),prober:engine::Prober::new()?,cloud_client:engine::client_builder().timeout(Duration::from_secs(12)).build()?,cloud_permits:Semaphore::new(4),notification_lock:Mutex::new(()),notification_wake:tokio::sync::Notify::new(),updates:dashboard_updates::Updates::new()});
    let writable=Arc::new(std::sync::atomic::AtomicBool::new(leader));
    let can_write=writable.clone();
    let standby_pool=app.bootstrap.clone();
    let router=read_api::routes().route("/",get(home)).route("/theme.js",get(theme_js)).route("/app.js",get(js)).route("/style.css",get(css)).route("/healthz",get(||async{"ok"})).route("/api/status",get(status)).route("/api/setup",post(setup)).route("/api/login",post(accounts::login)).route("/api/register",post(accounts::register)).route("/api/accounts",get(accounts::list).post(accounts::create)).route("/api/accounts/{username}",put(accounts::set_enabled).delete(accounts::delete_account)).route("/api/accounts/{username}/password",put(accounts::reset_password)).route("/api/registration",put(accounts::set_registration)).route("/api/password",put(accounts::change_password)).route("/api/logout",post(accounts::logout)).route("/api/overview",get(overview)).route("/api/overview/updates",get(dashboard_updates::subscribe)).route("/api/sites",post(save_new)).route("/api/sites/{id}",put(save_existing).delete(remove)).route("/api/sites/{id}/verify",post(verify)).route("/api/sites/{id}/enable",put(enable)).route("/api/sites/{id}/probe",post(probe_now)).route("/api/sites/{id}/report",get(report)).route("/api/history/events",get(history::events)).route("/api/sites/{id}/history/checks",get(history::checks)).route("/api/retention",put(retention)).route("/api/features",get(features::get_settings).put(features::save_settings)).route("/api/discover",post(discover)).route("/api/ddns/interfaces",get(ddns_interfaces)).route("/api/notifications",get(notifications::get_settings).put(notifications::save_settings)).route("/api/notifications/test",post(notifications::test_mail)).layer(DefaultBodyLimit::max(128*1024)).layer(axum::middleware::from_fn(features::middleware))
        .layer(axum::middleware::from_fn(move |req:axum::extract::Request,next:axum::middleware::Next| {
            let standby=!can_write.load(std::sync::atomic::Ordering::Acquire);
            let pool=standby_pool.clone();
            async move {
                if standby && req.uri().path().starts_with("/api/") {
                    if !matches!(*req.method(),axum::http::Method::GET|axum::http::Method::HEAD)
                        && !matches!(req.uri().path(),"/api/login"|"/api/logout"|"/api/mcp") {
                        return ApiError(StatusCode::SERVICE_UNAVAILABLE,"此实例处于待命状态，请在主实例修改配置".into()).into_response();
                    }
                    if features::refresh(&pool).await.is_err(){
                        return ApiError(StatusCode::SERVICE_UNAVAILABLE,"无法读取功能设置".into()).into_response();
                    }
                }
                next.run(req).await
            }
        }))
        .layer(axum::middleware::from_fn(headers)).with_state(app.clone());
    let updates_app=app.clone();
    let updates_worker=tokio::spawn(async move{updates_app.updates.listen(&updates_app.bootstrap).await});
    let worker_app=app.clone();
    let workers=async move {
        if !leader {
            sqlx::query("SELECT pg_advisory_lock(418027310215)").execute(&mut lease).await?;
            features::load(&worker_app.bootstrap).await?;
            worker_app.prepared_db.reset_runtime().await?;
            writable.store(true,std::sync::atomic::Ordering::Release);
        }
        let heartbeat=async {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if !matches!(tokio::time::timeout(Duration::from_secs(6),lease.ping()).await,Ok(Ok(()))) {
                    break;
                }
            }
        };
        tokio::select! {
            _=heartbeat=>{},
            _=engine::run(worker_app.clone())=>{},
            _=worker_app.prepared_db.listen_schedules()=>{},
            _=notifications::run(worker_app.clone())=>{},
        }
        Err::<(),_>(anyhow!("监视调度已停止"))
    };
    let addr=std::env::var("ORIGINPILOT_LISTEN").unwrap_or_else(|_|"0.0.0.0:8080".into());
    let listener=tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("OriginPilot listening on {addr}");
    let server=axum::serve(listener,router).with_graceful_shutdown(async move{shutdown().await;app.updates.stop();});
    let result=tokio::select! {
        r=workers=>r,
        r=std::future::IntoFuture::into_future(server)=>r.map_err(anyhow::Error::from),
    };
    updates_worker.abort();
    diagnostics.finish().await;
    drop(lock);
    result
}

async fn shutdown(){
    #[cfg(unix)] {
        if let Ok(mut term)=tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()){tokio::select!{_=tokio::signal::ctrl_c()=>{},_=term.recv()=>{}};return;}
    }
    let _=tokio::signal::ctrl_c().await;
}
#[cfg(test)] mod tests;

#[cfg(test)]
#[path = "edgeone_official_contract_test.rs"]
mod edgeone_official_contract_test;

#[cfg(test)]
mod route53_official_contract_test;
