//! Deployment and administrator feature switches.
use crate::{Api,ApiError,App,csrf,accounts::require_admin,model::{Config,Mode,OriginMode}};
use anyhow::{ensure,Result};
use axum::{extract::{Request,State},http::{HeaderMap,StatusCode},middleware::Next,response::{IntoResponse,Response},Json};
use serde::Deserialize;
use serde_json::json;
use std::{collections::{BTreeMap,HashSet},sync::{Arc,OnceLock,RwLock}};

const NAMES:&[&str]=&["monitor","simulation","automatic","ddns","public_monitor","origin_groups","manual_checks","cloud_verify","discovery","reports","notifications","accounts","registration"];
static ENV_DISABLED:OnceLock<HashSet<String>>=OnceLock::new();
static ADMIN_DISABLED:OnceLock<RwLock<HashSet<String>>>=OnceLock::new();
static GATE:tokio::sync::RwLock<()>=tokio::sync::RwLock::const_new(());

fn validate(disabled:HashSet<String>)->Result<HashSet<String>>{
    for name in &disabled{ensure!(NAMES.contains(&name.as_str()),"未知功能开关：{name}");}
    Ok(disabled)
}
fn parse(value:&str)->Result<HashSet<String>>{
    validate(value.split(',').map(str::trim).filter(|s|!s.is_empty()).map(str::to_owned).collect())
}
fn admin_disabled()->&'static RwLock<HashSet<String>>{
    ADMIN_DISABLED.get_or_init(||RwLock::new(HashSet::new()))
}
pub fn init()->Result<()>{
    let value=match std::env::var("ORIGINPILOT_DISABLE_FEATURES"){
        Ok(v)=>v,Err(std::env::VarError::NotPresent)=>String::new(),Err(e)=>return Err(e.into())
    };
    let _=ENV_DISABLED.set(parse(&value)?);
    Ok(())
}
pub async fn refresh(db:&sqlx::PgPool)->Result<()>{
    let value:String=sqlx::query_scalar("SELECT disabled::text FROM op_feature_settings WHERE id=1").fetch_one(db).await?;
    let disabled=validate(serde_json::from_str::<HashSet<String>>(&value)?)?;
    *admin_disabled().write().unwrap()=disabled;
    Ok(())
}
pub async fn load(db:&sqlx::PgPool)->Result<()>{
    refresh(db).await?;
    if !enabled("accounts"){
        sqlx::query("DELETE FROM op_auth_sessions WHERE username!='admin'").execute(db).await?;
    }
    Ok(())
}
fn effective(name:&str,env:Option<&HashSet<String>>,admin:&HashSet<String>)->bool{
    let allowed=|n:&str|!env.is_some_and(|d|d.contains(n))&&!admin.contains(n);
    allowed(name)&&(name!="registration"||allowed("accounts"))
}
pub fn enabled(name:&str)->bool{
    effective(name,ENV_DISABLED.get(),&admin_disabled().read().unwrap())
}
pub fn snapshot()->BTreeMap<&'static str,bool>{
    let admin=admin_disabled().read().unwrap();
    NAMES.iter().map(|&n|(n,effective(n,ENV_DISABLED.get(),&admin))).collect()
}
fn settings()->serde_json::Value{
    let admin=admin_disabled().read().unwrap();
    let env:BTreeMap<_,_>=NAMES.iter().map(|&n|(n,!ENV_DISABLED.get().is_some_and(|d|d.contains(n)))).collect();
    let configured:BTreeMap<_,_>=NAMES.iter().map(|&n|(n,!admin.contains(n))).collect();
    let effective:BTreeMap<_,_>=NAMES.iter().map(|&n|(n,effective(n,ENV_DISABLED.get(),&admin))).collect();
    json!({"environment":env,"configured":configured,"effective":effective})
}
pub async fn read_guard()->tokio::sync::RwLockReadGuard<'static,()>{
    GATE.read().await
}
pub async fn get_settings(State(a):State<Arc<App>>,h:HeaderMap)->Api{
    let _guard=read_guard().await;
    require_admin(&a,&h).await?;
    a.database().await?;
    Ok(Json(settings()))
}
#[derive(Deserialize)]
pub struct Input{disabled:Vec<String>}
pub async fn save_settings(State(a):State<Arc<App>>,h:HeaderMap,Json(input):Json<Input>)->Api{
    csrf(&h)?;
    let _guard=GATE.write().await;
    require_admin(&a,&h).await?;
    let db=a.database().await?;
    let next=validate(input.disabled.into_iter().collect())?;
    let old=snapshot();
    let reset=["monitor","simulation","automatic","ddns","public_monitor","origin_groups","accounts"].into_iter()
        .any(|n|old[n]!=effective(n,ENV_DISABLED.get(),&next));
    if reset{db.reset_runtime().await?;}
    let mut disabled:Vec<_>=next.iter().collect();disabled.sort();
    let value=serde_json::to_string(&disabled).map_err(anyhow::Error::from)?;
    let mut tx=a.bootstrap.begin().await?;
    sqlx::query("UPDATE op_feature_settings SET disabled=$1::jsonb WHERE id=1").bind(value).execute(&mut *tx).await?;
    if !effective("accounts",ENV_DISABLED.get(),&next){
        sqlx::query("DELETE FROM op_auth_sessions WHERE username!='admin'").execute(&mut *tx).await?;
    }
    crate::db::Db::notify_schedules(&mut tx).await?;
    tx.commit().await?;
    *admin_disabled().write().unwrap()=next;
    db.invalidate_schedules().await;
    Ok(Json(settings()))
}
fn mode_name(mode:Mode)->&'static str{
    match mode{Mode::Monitor=>"monitor",Mode::Simulation=>"simulation",Mode::Automatic=>"automatic",Mode::Ddns=>"ddns"}
}
pub fn allows(mode:Mode,origin_mode:OriginMode)->bool{
    enabled(mode_name(mode))&&(origin_mode==OriginMode::Direct||enabled("origin_groups"))
}
pub fn require_config(cfg:&Config)->Result<()>{
    ensure!(allows(cfg.mode,cfg.origin_mode),"此运行模式或源站组功能已禁用");
    Ok(())
}
fn route_feature(path:&str)->Option<&'static str>{
    if path=="/api/history/events" || (path.starts_with("/api/sites/")&&path.ends_with("/history/checks")){Some("reports")}
    else if path=="/api/discover"{Some("discovery")}
    else if path=="/api/notifications"||path.starts_with("/api/notifications/"){Some("notifications")}
    else if path=="/api/accounts"||path.starts_with("/api/accounts/"){Some("accounts")}
    else if matches!(path,"/api/register"|"/api/registration"){Some("registration")}
    else if path.starts_with("/api/sites/"){
        match path.rsplit('/').next(){Some("report")=>Some("reports"),Some("probe")=>Some("manual_checks"),Some("verify")=>Some("cloud_verify"),_=>None}
    }else{None}
}
pub async fn middleware(req:Request,next:Next)->Response{
    if !req.uri().path().starts_with("/api/")||req.uri().path()=="/api/features"{return next.run(req).await;}
    let _guard=read_guard().await;
    if let Some(feature)=route_feature(req.uri().path()){
        if !enabled(feature){
            return ApiError(StatusCode::FORBIDDEN,"此功能已禁用".into()).into_response();
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn feature_names_and_routes(){
        assert_eq!(parse(" ddns,notifications,ddns ").unwrap().len(),2);
        assert!(parse("typo").is_err());
        assert_eq!(route_feature("/api/sites/id/report"),Some("reports"));
        assert_eq!(route_feature("/api/sites/id/probe"),Some("manual_checks"));
        assert_eq!(route_feature("/api/accounts/user/password"),Some("accounts"));
        assert_eq!(route_feature("/api/password"),None);
        assert_eq!(route_feature("/api/sites/id/enable"),None);
        assert_eq!(route_feature("/api/features"),None);
    }
    #[test]fn feature_intersection(){
        let empty=HashSet::new();
        let env=parse("ddns,accounts").unwrap();
        let admin=parse("automatic,registration").unwrap();
        assert!(effective("ddns",None,&empty));
        assert!(!effective("ddns",Some(&env),&empty));
        assert!(!effective("automatic",Some(&env),&admin));
        assert!(!effective("registration",Some(&env),&empty));
        assert!(!effective("registration",None,&admin));
        assert!(effective("monitor",Some(&env),&admin));
    }
}
