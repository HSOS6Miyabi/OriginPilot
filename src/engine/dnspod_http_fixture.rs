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
enum Scenario { Create, Modify, UncertainCreate, DeniedRead, ExpiredReadiness, CnameLifecycle }
impl Scenario {
    fn is_cname(self)->bool{matches!(self,Self::CnameLifecycle)}
    fn typ(self)->&'static str{if self.is_cname(){"CNAME"}else{"A"}}
    fn primary(self)->&'static str{if self.is_cname(){"primary.fixture.example"}else{PRIMARY}}
    fn backup(self)->&'static str{if self.is_cname(){"backup.fixture.example"}else{BACKUP}}
    fn create_case(self)->bool{matches!(self,Self::Create|Self::UncertainCreate|Self::CnameLifecycle)}
}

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
    let scenario=server.scenario;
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
                "Name":LABEL,"Line":DEFAULT_LINE,"LineId":"0","Type":scenario.typ(),"Weight":null,
                "MonitorStatus":"","Remark":"","TTL":r.ttl,"MX":0,"DefaultNS":false,
            })).collect();
            let n=rows.len();
            Json(json!({"Response":{"RequestId":"loopback-list","RecordCountInfo":{"SubdomainCount":n,"TotalCount":n,"ListCount":n},"RecordList":rows}}))
        }
        GET=>{
            let Some(r)=&server.record else{return api_error("InvalidParameter.RecordIdInvalid")};
            assert_eq!(body["RecordId"],r.id);
            Json(json!({"Response":{"RequestId":"loopback-record","RecordInfo":{
                "Id":r.id,"SubDomain":LABEL,"RecordType":scenario.typ(),"RecordLine":DEFAULT_LINE,"RecordLineId":"0",
                "Value":r.value,"Weight":null,"MX":0,"TTL":r.ttl,"Enabled":1,"MonitorStatus":"","Remark":"",
                "UpdatedOn":"2026-12-19 00:00:00","DomainId":1,
            }}}))
        }
        CREATE|MODIFY=>{
            let (saved,_)=f.db.get(&f.site).await.unwrap().unwrap();
            let intent=saved.runtime.pending.expect("provider mutation must follow durable pending");
            let wanted=if scenario.is_cname()&&action==MODIFY{scenario.primary()}else{scenario.backup()};
            assert_eq!(saved.config.origin(&intent.to).unwrap().target,wanted);
            if action==CREATE {
                assert_eq!(body["SubDomain"],LABEL);
                assert_eq!(body["RecordType"],scenario.typ());
                assert_eq!(body["RecordLine"],DEFAULT_LINE);
                assert!(body.get("RecordLineId").is_none_or(|id|id=="0"),"selected default line must stay default");
                assert!(body.get("DnssecConflictMode").is_none(),"must not force deletion of other types");
                assert_eq!(body["Value"],wanted);
                assert!(body.get("RecordId").is_none());
                assert_eq!(body["TTL"],600);
                assert!(server.record.is_none(),"create must not replace an existing record");
                if matches!(server.scenario,Scenario::UncertainCreate) {
                    // Another actor installed the same value while our result was unknown.
                    server.record=Some(Record{id:88,value:BACKUP.into(),ttl:600});
                    server.hide_one_read=true;
                    return api_error("FailedOperation.UnknowError");
                }
                server.record=Some(Record{id:77,value:wanted.into(),ttl:600});
                // Simulate a newly accepted record missing from its index briefly.
                server.hide_one_read=true;
                Json(json!({"Response":{"RequestId":"loopback-create","RecordId":77}}))
            }else{
                let record=server.record.as_mut().expect("modify requires existing record");
                assert_eq!(body["RecordId"],record.id);
                assert_eq!(body["FieldList"],json!([{"Key":"value","Value":wanted}]),
                    "ModifyRecordFields must alter only the address; scope, type, TTL and routing stay put");
                assert_eq!(record.ttl,if scenario.is_cname(){600}else{900});
                record.value=wanted.into();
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
    let primary_healthy=Arc::new(std::sync::atomic::AtomicBool::new(false));
    let backup_healthy=primary_healthy.clone();
    let primary_state=primary_healthy.clone();
    let router=Router::new()
        .route("/",post(dns_pod))
        .route("/primary",get(move || {let state=primary_state.clone();async move{
            if state.load(std::sync::atomic::Ordering::SeqCst){StatusCode::OK}else{StatusCode::SERVICE_UNAVAILABLE}
        }}))
        .route("/backup",get(move || {let state=backup_healthy.clone();async move{
            if state.load(std::sync::atomic::Ordering::SeqCst){StatusCode::SERVICE_UNAVAILABLE}else{StatusCode::OK}
        }}))
        .with_state(fixture.clone());
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base=format!("http://{}",listener.local_addr().unwrap());
    let server=tokio::spawn(async move{axum::serve(listener,router).await.unwrap()});
    let app=make_app(db.clone()).await;
    let mut config=crate::tests::config();
    config.mode=Mode::Automatic;
    config.provider=Provider::Dnspod;
    config.zone_id=BASE_DOMAIN.into();
    config.dns_record_type=scenario.typ().into();
    config.failure_count=1;
    config.recovery_count=1;
    config.origins.truncate(2);
    config.origins[0].target=scenario.primary().into();
    config.origins[1].target=scenario.backup().into();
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
            Scenario::Create|Scenario::CnameLifecycle=>assert_eq!(s.runtime.pending_dns_record_id.as_deref(),Some("77")),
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
        if scenario.create_case() {
            let (mut restarting,_)=db.get(&site_id).await.unwrap().unwrap();
            restarting.runtime.pending.as_mut().unwrap().since=now()-61;
            db.commit(&site_id,&restarting.runtime,&[],&[]).await.unwrap();
        }
        cycle(app.clone(),db.clone(),site_id.clone(),"admin".into(),CycleKind::Confirmation,None).await.unwrap();
        if scenario.create_case() {
            let (after,_)=db.get(&site_id).await.unwrap().unwrap();
            assert!(after.runtime.pending.is_none());
            assert!(after.runtime.dns_creation_target.is_some(),"timeout must not erase the outstanding create intent");
            if matches!(scenario,Scenario::Create|Scenario::CnameLifecycle) {
                assert_eq!(after.runtime.pending_dns_record_id.as_deref(),Some("77"));
            }
            db.reset_runtime().await.unwrap();
            cycle(app.clone(),db.clone(),site_id.clone(),"admin".into(),CycleKind::Health,None).await.unwrap();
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
            assert_eq!(final_site.runtime.observed_target,scenario.backup());
            assert!(final_site.runtime.dns_creation_target.is_none());
        }
        let seen=fixture.provider.lock().await.actions.clone();
        assert!(seen[actions.len()..].iter().all(|a|a==LIST||a==GET),"{seen:?}");
        assert!(seen.len()>actions.len(),"{seen:?}");
        eprintln!("{scenario:?}: {}",seen.join(" -> "));
        if scenario.is_cname() {
            // Repeated healthy backup probes must not send another mutation.
            cycle(app.clone(),db.clone(),site_id.clone(),"admin".into(),CycleKind::Health,None).await.unwrap();
            let count=|actions:&[String],kind:&str|actions.iter().filter(|a|a.as_str()==kind).count();
            let actions=fixture.provider.lock().await.actions.clone();
            assert_eq!((count(&actions,CREATE),count(&actions,MODIFY)),(1,0));
            // Advance persisted fixture timestamps beyond the configured retry/refresh budgets.
            // Keep the same normal configuration and actual new loopback health observations.
            let (mut next,_)=db.get(&site_id).await.unwrap().unwrap();
            next.runtime.last_attempt=now()-60;
            next.runtime.last_cloud_attempt=now()-60;
            next.runtime.last_switch=now()-60;
            db.commit(&site_id,&next.runtime,&[],&[]).await.unwrap();
            primary_healthy.store(true,std::sync::atomic::Ordering::SeqCst);
            // Health.observe intentionally ignores same-second samples. Wait
            // for a real fresh sample boundary, not an artificial health reset.
            let previous=next.runtime.health.values().filter_map(|h|h.last.as_ref().map(|s|s.ts)).max().unwrap();
            tokio::time::timeout(Duration::from_secs(3),async{
                while now()<=previous {tokio::time::sleep(Duration::from_millis(20)).await;}
            }).await.expect("real health clock must advance beyond prior observations");
            cycle(app.clone(),db.clone(),site_id.clone(),"admin".into(),CycleKind::Health,None).await.unwrap();
            let (mut pending,_)=db.get(&site_id).await.unwrap().unwrap();
            let primary=&pending.runtime.health[&pending.config.origins[0].id];
            let backup=&pending.runtime.health[&pending.config.origins[1].id];
            assert!(primary.last.as_ref().is_some_and(|s|s.ts>previous&&s.ok));
            assert!(backup.last.as_ref().is_some_and(|s|s.ts>previous&&!s.ok&&s.eligible));
            assert!(pending.runtime.pending.is_some());
            assert_eq!(pending.runtime.dns_record_id.as_deref(),Some("77"));
            pending.runtime.last_cloud_attempt=now()-6;
            db.commit(&site_id,&pending.runtime,&[],&[]).await.unwrap();
            cycle(app.clone(),db.clone(),site_id.clone(),"admin".into(),CycleKind::Confirmation,None).await.unwrap();
            let (completed,_)=db.get(&site_id).await.unwrap().unwrap();
            assert!(completed.runtime.pending.is_none());
            assert_eq!(completed.runtime.observed_target,scenario.primary());
            assert_eq!(completed.runtime.dns_record_id.as_deref(),Some("77"));
            // Stable target must remain a no-write even beyond retry and cloud refresh.
            let (mut stable,_)=db.get(&site_id).await.unwrap().unwrap();
            stable.runtime.last_attempt=now()-60;
            stable.runtime.last_cloud_attempt=now()-60;
            db.commit(&site_id,&stable.runtime,&[],&[]).await.unwrap();
            let previous=stable.runtime.health.values().filter_map(|h|h.last.as_ref().map(|s|s.ts)).max().unwrap();
            tokio::time::timeout(Duration::from_secs(3),async{
                while now()<=previous {tokio::time::sleep(Duration::from_millis(20)).await;}
            }).await.expect("real stable sample clock must advance");
            cycle(app.clone(),db.clone(),site_id.clone(),"admin".into(),CycleKind::Health,None).await.unwrap();
            let (stable,_)=db.get(&site_id).await.unwrap().unwrap();
            assert!(stable.runtime.health[&stable.config.origins[0].id].last.as_ref().is_some_and(|s|s.ts>previous&&s.ok));
            assert!(stable.runtime.pending.is_none());
            assert_eq!(stable.runtime.observed_target,scenario.primary());
            let server=fixture.provider.lock().await;
            assert_eq!((count(&server.actions,CREATE),count(&server.actions,MODIFY)),(1,1));
            let record=server.record.as_ref().unwrap();
            assert_eq!((record.id,record.value.as_str(),record.ttl),(77,scenario.primary(),600));
        }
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
async fn dnspod_cname_create_confirm_update_and_stay_without_replay() {run_scenario(Scenario::CnameLifecycle).await;}
