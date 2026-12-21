//! Independently authored from DNSPod's public API schema, not adapter structs.
//! List: https://cloud.tencent.com/document/api/1427/56166
//! Create: https://cloud.tencent.com/document/product/1427/56180
//! Update: https://cloud.tencent.com/document/api/1427/83364
//! Read by ID: https://cloud.tencent.com/document/product/1427/56168

use super::*;
use axum::{extract::State, http::{HeaderMap, StatusCode}, routing::{get,post}, Json, Router};
use serde_json::{json,Value};
use std::sync::Arc;
use tokio::sync::{Mutex,RwLock,Semaphore};

const BASE_DOMAIN:&str="example.com";
const LABEL:&str="www";
const PRIMARY:&str="192.0.2.1";
const BACKUP:&str="192.0.2.2";
const DEFAULT_LINE:&str="\u{9ed8}\u{8ba4}";
const LIST:&str="DescribeRecordList";
const CREATE:&str="CreateRecord";
const MODIFY:&str="ModifyRecordFields";
const GET:&str="DescribeRecord";

#[derive(Clone,Copy,Debug)]
enum Scenario { Create, Modify, UncertainCreate, DeniedRead, ExpiredReadiness }

struct Record { id:u64, value:String, ttl:u64 }
struct Mock {
    record:Option<Record>,
    actions:Vec<String>,
    scenario:Scenario,
    hide_one_read:bool,
}
struct Fixture { provider:Mutex<Mock>, db:Db, site:String }

fn api_error(code:&str)->Json<Value> {
    Json(json!({"Response":{"RequestId":"loopback-error","Error":{"Code":code,"Message":"Synthetic vendor response"}}}))
}

async fn dns_pod(State(f):State<Arc<Fixture>>,headers:HeaderMap,Json(body):Json<Value>)->Json<Value> {
    assert_eq!(headers["x-tc-version"],"2021-03-23");
    assert_eq!(body["Domain"],BASE_DOMAIN);
    assert!(body.get("DomainId").is_none(),"numeric zone must not override configured DNS scope");
    let action=headers["x-tc-action"].to_str().unwrap().to_owned();
    let mut server=f.provider.lock().await;
    server.actions.push(action.clone());
    match action.as_str() {
        LIST=>{
            assert_eq!(body.get("SubDomain").or_else(||body.get("Subdomain")).and_then(Value::as_str),Some(LABEL));
            assert_eq!(body.get("Offset").and_then(Value::as_u64).unwrap_or(0),0);
            if matches!(server.scenario,Scenario::DeniedRead) {
                return api_error("OperationDenied.NoPermissionToOperateDomain");
            }
            let hidden=std::mem::take(&mut server.hide_one_read);
            let records=if hidden {None}else{server.record.as_ref()};
            // ErrorOnEmpty=no and the documented empty-list error are both
            // explicit vendor representations; no generic failures mean absence.
            if records.is_none() && body["ErrorOnEmpty"]!="no" {
                return api_error("ResourceNotFound.NoDataOfRecord");
            }
            let rows:Vec<_>=records.into_iter().map(|r|json!({
                "RecordId":r.id,"Value":r.value,"Status":"ENABLE","UpdatedOn":"2026-12-19 00:00:00",
                "Name":LABEL,"Line":DEFAULT_LINE,"LineId":"0","Type":"A","Weight":null,
                "MonitorStatus":"","Remark":"","TTL":r.ttl,"MX":0,"DefaultNS":false,
            })).collect();
            let n=rows.len();
            Json(json!({"Response":{"RequestId":"loopback-list","RecordCountInfo":{"SubdomainCount":n,"TotalCount":n,"ListCount":n},"RecordList":rows}}))
        }
        GET=>{
            let Some(r)=&server.record else{return api_error("InvalidParameter.RecordIdInvalid")};
            assert_eq!(body["RecordId"],r.id);
            Json(json!({"Response":{"RequestId":"loopback-record","RecordInfo":{
                "Id":r.id,"SubDomain":LABEL,"RecordType":"A","RecordLine":DEFAULT_LINE,"RecordLineId":"0",
                "Value":r.value,"Weight":null,"MX":0,"TTL":r.ttl,"Enabled":1,"MonitorStatus":"","Remark":"",
                "UpdatedOn":"2026-12-19 00:00:00","DomainId":1,
            }}}))
        }
        CREATE|MODIFY=>{
            let (saved,_)=f.db.get(&f.site).await.unwrap().unwrap();
            let intent=saved.runtime.pending.expect("provider mutation must follow durable pending");
            assert_eq!(saved.config.origin(&intent.to).unwrap().target,BACKUP);
            if action==CREATE {
                assert_eq!(body["SubDomain"],LABEL);
                assert_eq!(body["RecordType"],"A");
                assert_eq!(body["RecordLine"],DEFAULT_LINE);
                assert!(body.get("RecordLineId").is_none_or(|id|id=="0"),"selected default line must stay default");
                assert!(body.get("DnssecConflictMode").is_none(),"must not force deletion of other types");
                assert_eq!(body["Value"],BACKUP);
                assert!(body.get("RecordId").is_none());
                assert_eq!(body["TTL"],600);
                assert!(server.record.is_none(),"create must not replace an existing record");
                if matches!(server.scenario,Scenario::UncertainCreate) {
                    // Another actor installed the same value while our result was unknown.
                    server.record=Some(Record{id:88,value:BACKUP.into(),ttl:600});
                    server.hide_one_read=true;
                    return api_error("FailedOperation.UnknowError");
                }
                server.record=Some(Record{id:77,value:BACKUP.into(),ttl:600});
                // Simulate a newly accepted record missing from its index briefly.
                server.hide_one_read=true;
                Json(json!({"Response":{"RequestId":"loopback-create","RecordId":77}}))
            }else{
                let record=server.record.as_mut().expect("modify requires existing record");
                assert_eq!(body["RecordId"],record.id);
                assert_eq!(body["FieldList"],json!([{"Key":"value","Value":BACKUP}]),
                    "ModifyRecordFields must alter only the address; scope, type, TTL and routing stay put");
                assert_eq!(record.ttl,900);
                record.value=BACKUP.into();
                Json(json!({"Response":{"RequestId":"loopback-modify","RecordId":record.id}}))
            }
        }
        _=>panic!("unexpected DNSPod action: {action}"),
    }
}

async fn make_app(db:Db)->Arc<App> {
    let bootstrap=db.pool.clone();
    Arc::new(App{
        db:RwLock::new(Some(db.clone())),bootstrap,vault:crate::db::Vault::new(&[17;32]).unwrap(),data:std::env::temp_dir(),
        prepared_db:db,setup_token:Mutex::new(String::new()),setup_lock:Mutex::new(()),
        password:RwLock::new(String::new()),login_attempts:Mutex::new(HashMap::new()),
        registration_attempts:Mutex::new((0,0)),account_lock:Mutex::new(()),password_permits:Arc::new(Semaphore::new(1)),
        site_creation_lock:Mutex::new(()),manual_probe_permits:Semaphore::new(1),locks:Mutex::new(HashMap::new()),account_gates:Mutex::new(HashMap::new()),
        prober:Prober::new().unwrap(),cloud_client:client_builder().timeout(Duration::from_secs(3)).build().unwrap(),
        cloud_permits:Semaphore::new(1),notification_lock:Mutex::new(()),notification_wake:tokio::sync::Notify::new(),updates:crate::dashboard_updates::Updates::new(),
    })
}

async fn run_scenario(scenario:Scenario) {
    let db=crate::db::test_db().await;
    let site_id=id();
    let fixture=Arc::new(Fixture{db:db.clone(),site:site_id.clone(),provider:Mutex::new(Mock{
        record:matches!(scenario,Scenario::Modify).then(||Record{id:42,value:PRIMARY.into(),ttl:900}),
        actions:Vec::new(),scenario,hide_one_read:false,
    })});
    let router=Router::new()
        .route("/",post(dns_pod))
        .route("/primary",get(||async{StatusCode::SERVICE_UNAVAILABLE}))
        .route("/backup",get(||async{StatusCode::OK}))
        .with_state(fixture.clone());
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base=format!("http://{}",listener.local_addr().unwrap());
    let server=tokio::spawn(async move{axum::serve(listener,router).await.unwrap()});
    let app=make_app(db.clone()).await;
    let mut config=crate::tests::config();
    config.mode=Mode::Automatic;
    config.provider=Provider::Dnspod;
    config.zone_id=BASE_DOMAIN.into();
    config.dns_record_type="A".into();
    config.failure_count=1;
    config.recovery_count=1;
    config.origins.truncate(2);
    config.origins[0].target=PRIMARY.into();
    config.origins[1].target=BACKUP.into();
    for (origin,route) in config.origins.iter_mut().zip(["primary","backup"]) {
        origin.connect_mode=ConnectionMode::Independent;
        origin.health_url=format!("{base}/{route}");
        origin.failure_conditions=vec![Condition{kind:ConditionKind::Unavailable,name:String::new(),value:String::new(),min:0,max:0,milliseconds:0}];
    }
    if matches!(scenario,Scenario::Modify) {config.record_id="42".into();}
    let original_record_id=config.record_id.clone();
    let provider_cfg=config.clone();
    let creds=Credentials{access_id:"ONLY_LOOPBACK_FIXTURE".into(),secret_key:"not-a-real-credential".into()};
    let secret=app.vault.encode_credentials(&site_id,&creds).unwrap();
    db.create(&Site{id:site_id.clone(),config,runtime:Runtime::default(),has_credentials:true},&secret).await.unwrap();

    providers::with_test_provider_endpoint(base,async {
        if matches!(scenario,Scenario::ExpiredReadiness) {
            let stages=std::cell::Cell::new(0);
            let result=providers::create_dns_if(&app.cloud_client,&provider_cfg,&creds,BACKUP,||{
                stages.set(stages.get()+1);
                stages.get()==1
            }).await.unwrap();
            assert!(result.is_none(),"expired health before Create is a proven non-write");
            assert_eq!(stages.get(),2);
            assert_eq!(fixture.provider.lock().await.actions,&[LIST]);
            assert!(db.get(&site_id).await.unwrap().unwrap().0.runtime.pending.is_none());
            eprintln!("ExpiredReadiness: DescribeRecordList -> deferred");
            return;
        }
        cycle(app.clone(),db.clone(),site_id.clone(),"admin".into(),CycleKind::Health,None).await.unwrap();
        let (s,_)=db.get(&site_id).await.unwrap().unwrap();
        assert_eq!(s.config.record_id,original_record_id);
        if matches!(scenario,Scenario::DeniedRead) {
            assert!(s.runtime.pending.is_none());
            assert!(!s.runtime.dns_missing&&s.runtime.status=="cloud_error");
            assert_eq!(fixture.provider.lock().await.actions,&[LIST]);
            return;
        }
        assert!(s.runtime.pending.is_some(),"{scenario:?}: {:?}",fixture.provider.lock().await.actions);
        let expected_id=if matches!(scenario,Scenario::Modify) {42}else{77};
        match scenario {
            Scenario::Create=>assert_eq!(s.runtime.pending_dns_record_id.as_deref(),Some("77")),
            Scenario::UncertainCreate=>assert!(s.runtime.pending_dns_record_id.is_none()),
            _=>{},
        }
        let actions=fixture.provider.lock().await.actions.clone();
        let write=if matches!(scenario,Scenario::Modify){MODIFY}else{CREATE};
        assert_eq!(actions.iter().filter(|a|a.as_str()==write).count(),1);
        assert_eq!(actions.first().map(String::as_str),Some(LIST));
        assert_eq!(actions.last().map(String::as_str),Some(write));
        assert!(actions[..actions.len()-1].iter().all(|a|a==LIST||a==GET));
        assert!(actions.len()>=3,"the controller must read before and after acquiring a write slot");

        // Reset the scheduler's observations as on restart, retaining durable intent.
        db.reset_runtime().await.unwrap();
        if matches!(scenario,Scenario::Create|Scenario::UncertainCreate) {
            let (mut restarting,_)=db.get(&site_id).await.unwrap().unwrap();
            restarting.runtime.pending.as_mut().unwrap().since=now()-61;
            db.commit(&site_id,&restarting.runtime,&[],&[]).await.unwrap();
        }
        cycle(app.clone(),db.clone(),site_id.clone(),"admin".into(),CycleKind::Confirmation,None).await.unwrap();
        if matches!(scenario,Scenario::Create|Scenario::UncertainCreate) {
            let (after,_)=db.get(&site_id).await.unwrap().unwrap();
            assert!(after.runtime.pending.is_none());
            assert!(after.runtime.dns_creation_target.is_some(),"timeout must not erase the outstanding create intent");
            if matches!(scenario,Scenario::Create) {
                assert_eq!(after.runtime.pending_dns_record_id.as_deref(),Some("77"));
            }
            db.reset_runtime().await.unwrap();
            cycle(app,db.clone(),site_id.clone(),"admin".into(),CycleKind::Health,None).await.unwrap();
        }
        let (final_site,_)=db.get(&site_id).await.unwrap().unwrap();
        assert!(final_site.runtime.pending.is_none());
        assert!(final_site.runtime.pending_dns_record_id.is_none());
        assert_eq!(final_site.config.record_id,original_record_id);
        if matches!(scenario,Scenario::UncertainCreate) {
            assert!(final_site.runtime.dns_record_id.is_none(),"matching target does not prove ownership of a foreign record");
            assert!(final_site.runtime.dns_creation_target.is_some());
            assert_eq!(final_site.runtime.status,"cloud_error");
        }else{
            assert_eq!(final_site.runtime.dns_record_id,Some(expected_id.to_string()));
            assert_eq!(final_site.runtime.observed_target,BACKUP);
            assert!(final_site.runtime.dns_creation_target.is_none());
        }
        let seen=fixture.provider.lock().await.actions.clone();
        assert!(seen[actions.len()..].iter().all(|a|a==LIST||a==GET),"{seen:?}");
        assert!(seen.len()>actions.len(),"{seen:?}");
        eprintln!("{scenario:?}: {}",seen.join(" -> "));
    }).await;
    server.abort();
}

#[tokio::test]
async fn dnspod_create_is_confirmed_without_rebinding_original_config() {run_scenario(Scenario::Create).await;}
#[tokio::test]
async fn dnspod_failover_modifies_only_the_existing_record_id() {run_scenario(Scenario::Modify).await;}
#[tokio::test]
async fn dnspod_uncertain_create_never_adopts_another_record_with_same_value() {run_scenario(Scenario::UncertainCreate).await;}
#[tokio::test]
async fn dnspod_lookup_denied_does_not_arm_a_creation() {run_scenario(Scenario::DeniedRead).await;}


#[tokio::test]
async fn dnspod_readiness_can_expire_between_absence_read_and_write() {run_scenario(Scenario::ExpiredReadiness).await;}


#[tokio::test]
async fn standalone_legacy_monitor_actual_health_and_no_cloud_calls() {
    use std::sync::atomic::{AtomicBool,AtomicUsize,Ordering};
    let db=crate::db::test_db().await;
    let healthy=Arc::new(AtomicBool::new(true));
    let origin_calls=Arc::new(AtomicUsize::new(0));
    let public_calls=Arc::new(AtomicUsize::new(0));
    let cloud_calls=Arc::new(AtomicUsize::new(0));
    let router=Router::new()
        .route("/origin",get({let h=healthy.clone();let n=origin_calls.clone();move||{
            let status=if h.load(Ordering::SeqCst){StatusCode::OK}else{StatusCode::SERVICE_UNAVAILABLE};
            n.fetch_add(1,Ordering::SeqCst);async move{status}
        }}))
        .route("/public",get({let h=healthy.clone();let n=public_calls.clone();move||{
            let status=if h.load(Ordering::SeqCst){StatusCode::OK}else{StatusCode::SERVICE_UNAVAILABLE};
            n.fetch_add(1,Ordering::SeqCst);async move{status}
        }}))
        .fallback({let n=cloud_calls.clone();move||{n.fetch_add(1,Ordering::SeqCst);async{StatusCode::BAD_REQUEST}}});
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base=format!("http://{}",listener.local_addr().unwrap());
    let task=tokio::spawn(async move{axum::serve(listener,router).await.unwrap()});
    let app=make_app(db.clone()).await;
    let mut cfg=crate::tests::config();
    cfg.provider=Provider::Standalone;cfg.mode=Mode::Monitor;cfg.zone_id.clear();
    cfg.origins.truncate(1);cfg.failure_count=1;cfg.recovery_count=1;
    cfg.origins[0].target="127.0.0.1".into();
    cfg.origins[0].connect_mode=ConnectionMode::Independent;
    cfg.origins[0].health_url=format!("{base}/origin");
    cfg.public_url=format!("{base}/public");
    cfg.validate(&Credentials::default()).unwrap();
    let site_id=id();let origin_id=cfg.origins[0].id.clone();
    let seed=Site{id:site_id.clone(),config:cfg.clone(),runtime:Runtime::default(),has_credentials:false};
    db.create(&seed,"").await.unwrap();
    let mut raw=serde_json::to_value(&cfg).unwrap();
    raw["legacy_extension"]=json!({"keep":"literal"});raw["origins"][0]["legacy_origin_extension"]=json!(true);
    let raw=serde_json::to_string_pretty(&raw).unwrap();
    let opaque="synthetic-opaque-envelope-not-a-real-key";
    sqlx::query("UPDATE op_sites SET config=$1,secret=$2 WHERE id=$3").bind(&raw).bind(opaque).bind(&site_id).execute(&db.pool).await.unwrap();
    let before:(String,String,String)=sqlx::query_as("SELECT config,secret,resource_key FROM op_sites WHERE id=$1").bind(&site_id).fetch_one(&db.pool).await.unwrap();
    let inventory=db.inventory_owned("admin").await.unwrap();
    assert!(inventory.sites.iter().any(|s|s.id==site_id&&!s.has_credentials));
    assert!(inventory.unavailable.is_empty());
    let (site,projected)=db.get_owned(&site_id,"admin").await.unwrap().unwrap();
    assert!(projected.is_empty()&&!site.has_credentials);
    let listener_db=db.clone();
    let scheduler_listener=tokio::spawn(async move{listener_db.listen_schedules().await});
    let schedules=tokio::time::timeout(Duration::from_secs(5),async{
        loop{
            if let Some(s)=db.schedules().await.unwrap(){break s}
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.unwrap();
    assert!(schedules.iter().any(|s|s.id==site_id&&s.owner=="admin"&&s.enabled&&s.mode==Mode::Monitor&&s.origin_mode==OriginMode::Direct));
    let mut invalid=cfg.clone();invalid.mode=Mode::Automatic;assert!(invalid.validate(&Credentials::default()).is_err());
    let mut invalid=cfg.clone();invalid.origins.push(invalid.origins[0].clone());assert!(invalid.validate(&Credentials::default()).is_err());
    let mut invalid=cfg.clone();invalid.zone_id="zone-fixture".into();assert!(invalid.validate(&Credentials::default()).is_err());
    let start=now();
    providers::with_test_provider_endpoint(base.clone(),async {
        for (i,state) in [true,false,true].into_iter().enumerate() {
            if i>0 {
                let previous=db.get(&site_id).await.unwrap().unwrap().0.runtime.last_cycle;
                tokio::time::timeout(Duration::from_secs(3),async {
                    while now()<=previous {tokio::time::sleep(Duration::from_millis(20)).await;}
                }).await.unwrap();
            }
            healthy.store(state,Ordering::SeqCst);
            cycle(app.clone(),db.clone(),site_id.clone(),"admin".into(),CycleKind::Health,None).await.unwrap();
            let (s,empty)=db.get(&site_id).await.unwrap().unwrap();assert!(empty.is_empty());
            assert_eq!(s.runtime.status,"monitoring");
            assert_eq!(s.runtime.health[&origin_id].status,if state{HealthStatus::Healthy}else{HealthStatus::Unhealthy});
            assert_eq!(s.runtime.public.as_ref().unwrap().ok,state);
            assert!(s.runtime.standalone_unbound()&&s.runtime.active.is_none());
            assert_eq!(s.runtime.last_switch,0);
        }
    }).await;
    assert_eq!(origin_calls.load(Ordering::SeqCst),3);
    assert_eq!(public_calls.load(Ordering::SeqCst),3);
    assert_eq!(cloud_calls.load(Ordering::SeqCst),0);
    let report=db.report_between(&site_id,start-1,now()+1).await.unwrap();
    assert!(report.events.iter().any(|e|e.kind=="origin_down"));
    assert!(report.events.iter().any(|e|e.kind=="origin_up"));
    assert!(report.events.iter().any(|e|e.kind=="public_down"));
    assert!(report.events.iter().any(|e|e.kind=="public_up"));
    assert!(report.events.iter().all(|e|!e.kind.starts_with("switch_")));
    let after:(String,String,String)=sqlx::query_as("SELECT config,secret,resource_key FROM op_sites WHERE id=$1").bind(&site_id).fetch_one(&db.pool).await.unwrap();
    assert_eq!(before,after,"normal monitoring may update runtime and history, never config or legacy identity");
    let (unchanged,_)=db.get(&site_id).await.unwrap().unwrap();
    assert!(db.update_standalone(&unchanged).await.is_err(),"typed edit must not erase unknown historical keys");
    let (mut paused,_)=db.get(&site_id).await.unwrap().unwrap();
    paused.config.enabled=false;paused.runtime.status="paused".into();
    db.toggle_standalone(&paused).await.unwrap();
    let (changed,secret,key):(String,String,String)=sqlx::query_as("SELECT config,secret,resource_key FROM op_sites WHERE id=$1").bind(&site_id).fetch_one(&db.pool).await.unwrap();
    let mut expected:Value=serde_json::from_str(&before.0).unwrap();expected["enabled"]=json!(false);
    assert_eq!(serde_json::from_str::<Value>(&changed).unwrap(),expected);
    assert_eq!(secret,opaque);assert_eq!(key,before.2);
    scheduler_listener.abort();
    task.abort();
}
