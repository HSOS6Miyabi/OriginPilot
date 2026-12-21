use std::fs::File;
use serde_json::{json,Value};
mod old { use serde::{Serialize,Deserialize}; use std::collections::HashMap; #[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Sample { pub ts: i64, pub ok: bool, #[serde(default)] pub eligible: bool, pub latency: i64, pub status_code: i64, pub detail: String, #[serde(default)] pub conditions: Vec<bool> }

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus { #[default] Unknown, Healthy, Unhealthy, Suppressed }

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Health {
    pub status: HealthStatus,
    pub successes: u32,
    pub failures: u32,
    pub good_since: i64,
    pub last: Option<Sample>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pending { pub from: String, pub to: String, pub since: i64, pub request_id: String }

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Runtime {
    pub active: Option<String>,
    pub observed_target: String,
    pub health: HashMap<String, Health>,
    pub public: Option<Sample>,
    pub last_cycle: i64,
    pub last_switch: i64,
    pub last_attempt: i64,
    pub last_cloud: i64,
    pub last_cloud_attempt: i64,
    pub pending: Option<Pending>,
    pub status: String,
    pub cloud_error: String,
    pub dns_record_id: Option<String>,
    pub pending_dns_record_id: Option<String>,
    // A content-only update must preserve the provider's original TTL.
    // Cloudflare's Auto value is the literal 1, not a fixed TTL.
    pub pending_dns_ttl: Option<u64>,
    // A scheduled creation may have reached the provider even without a reply.
    // Keep its target after the normal confirmation window; never infer its ID.
    pub dns_creation_target: Option<String>,
    pub dns_missing: bool,
} }
mod new { use serde::{Serialize,Deserialize}; use std::collections::HashMap; #[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Sample { pub ts: i64, pub ok: bool, #[serde(default)] pub eligible: bool, pub latency: i64, pub status_code: i64, pub detail: String, #[serde(default)] pub conditions: Vec<bool> }

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus { #[default] Unknown, Healthy, Unhealthy, Suppressed }

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Health {
    pub status: HealthStatus,
    pub successes: u32,
    pub failures: u32,
    pub good_since: i64,
    pub last: Option<Sample>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pending { pub from: String, pub to: String, pub since: i64, pub request_id: String }

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Runtime {
    pub active: Option<String>,
    pub observed_target: String,
    pub health: HashMap<String, Health>,
    pub public: Option<Sample>,
    pub last_public_failure: Option<Sample>,
    pub public_health: Health,
    pub public_incident: bool,
    pub last_cycle: i64,
    pub last_switch: i64,
    pub last_attempt: i64,
    pub last_cloud: i64,
    pub last_cloud_attempt: i64,
    pub pending: Option<Pending>,
    pub status: String,
    pub cloud_error: String,
    pub dns_record_id: Option<String>,
    pub pending_dns_record_id: Option<String>,
    // A content-only update must preserve the provider's original TTL.
    // Cloudflare's Auto value is the literal 1, not a fixed TTL.
    pub pending_dns_ttl: Option<u64>,
    // A scheduled creation may have reached the provider even without a reply.
    // Keep its target after the normal confirmation window; never infer its ID.
    pub dns_creation_target: Option<String>,
    pub dns_missing: bool,
} }
const BASE:&str="599aedec139afbf702f0f24a7fb2af600bf193f8";
const MODEL_BLOB:&str="4891235d01d21299eade6bed1377eee87e9d341f";
const START:i64=1_800_000_000/86400*86400+1000;
fn step(i:usize,history:bool)->Value{
    let ts=START+i as i64*15;
    let detail="synthetic routine public observation 200 OK".to_owned();
    let a=old::Sample{ts,ok:true,eligible:false,latency:31,status_code:200,detail:detail.clone(),conditions:vec![]};
    let b=new::Sample{ts,ok:true,eligible:false,latency:31,status_code:200,detail:detail.clone(),conditions:vec![]};
    assert_eq!(serde_json::to_value(&a).unwrap(),serde_json::to_value(&b).unwrap());
    let mut ar=old::Runtime::default();
    ar.public=Some(a.clone());ar.health.insert("synthetic_origin".into(),old::Health{status:old::HealthStatus::Healthy,successes:i as u32+3,failures:0,good_since:START,last:Some(a.clone())});
    ar.last_cycle=ts;ar.status="monitoring".into();
    let mut br=new::Runtime::default();
    br.public=Some(b.clone());br.health.insert("synthetic_origin".into(),new::Health{status:new::HealthStatus::Healthy,successes:i as u32+3,failures:0,good_since:START,last:Some(b.clone())});
    br.public_health=new::Health{status:new::HealthStatus::Healthy,successes:i as u32+3,failures:0,good_since:START,last:Some(b.clone())};
    br.public_incident=false;br.last_cycle=ts;br.status="monitoring".into();
    if history {br.last_public_failure=Some(new::Sample{ts:START-60,ok:false,eligible:true,latency:70,status_code:503,detail:"synthetic previously observed public failure".into(),conditions:vec![]});}
    let old_runtime=serde_json::to_string(&ar).unwrap();let new_runtime=serde_json::to_string(&br).unwrap();
    let mut public=serde_json::to_value(&a).unwrap();public["origin_id"]=json!("@public");
    let mut origin=serde_json::to_value(&a).unwrap();origin["origin_id"]=json!("synthetic_origin");
    json!({"old_runtime":old_runtime,"new_runtime":new_runtime,"samples":[origin,public]})
}
fn fixture(history:bool)->Value {
    let initial_old=serde_json::to_string(&old::Runtime::default()).unwrap();
    let initial_new=serde_json::to_string(&new::Runtime::default()).unwrap();
    let migrated:new::Runtime=serde_json::from_str(&initial_old).unwrap();
    assert!(migrated.last_public_failure.is_none()&&!migrated.public_incident);
    let warmup:Vec<_>=(1..=50).map(|i|step(i,history)).collect();
    let measure:Vec<_>=(51..=300).map(|i|step(i,history)).collect();
    json!({"scope":"synthetic_op_runtime_pair_v1","old_commit":BASE,"new_commit":"46827566aa7bd42d3b7b5d369456ccbeb6c045f5",
      "candidate_commit_status":"frozen_actual_commit","candidate_model_blob":MODEL_BLOB,
      "source_sql_unchanged_verified":true,"source_sql_verification":"primary independently attested steady commit unchanged; fixed baseline SQL benchmark only",
      "synthetic_scenario":if history{"healthy_with_retained_failure"}else{"healthy_without_previous_failure"},
      "old_initial":initial_old,"new_initial":initial_new,"warmup":warmup,"measure":measure})
}
fn main(){
    let args:Vec<_>=std::env::args().collect();assert_eq!(args.len(),3);
    for (history,target) in [(false,&args[1]),(true,&args[2])] {
        let f=fixture(history);let old=f["measure"][0]["old_runtime"].as_str().unwrap().len();let new=f["measure"][0]["new_runtime"].as_str().unwrap().len();
        serde_json::to_writer(File::create(target).unwrap(),&f).unwrap();
        println!("synthetic history={history}: actual serde sample runtime bytes old={old}, new={new}; 50 warmup/250 measured steps");
    }
}
