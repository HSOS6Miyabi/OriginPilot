//! Independent Cloudflare v4 HTTP contract tests. The vendor expectations were
//! frozen before inspecting the adapter; see tests/fixtures/cloudflare_v4_zone_contract_v1.md.
//! These requests can only reach a disposable loopback listener, not an account.
use super::*;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    routing::get,
    Json, Router,
};
use std::{collections::BTreeMap, sync::{Arc, Mutex}};

const ZONE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RECORD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OTHER: &str = "cccccccccccccccccccccccccccccccc";
const NAME: &str = "origin.example.test";
const OLD: &str = "192.0.2.33";
const NEW: &str = "192.0.2.44";
const AUTH: &str = "Bearer localhost-contract-test";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    Ordinary, MixedGray, MixedOrange, ExactGrayLb, LbDenied, IncompleteOwner,
    BadPagination, Create, ChangedTtl, ProxiedLegacy, CnameLifecycle,
}
#[derive(Default)]
struct Seen {
    owner_get: usize,
    balancers_get: usize,
    writes: Vec<&'static str>,
    cname_target: Option<&'static str>,
}
#[derive(Clone)]
struct Fixture {case:Case, seen:Arc<Mutex<Seen>>}

fn response(result:Value) -> Value {
    json!({"success":true,"errors":[],"messages":[],"result":result})
}
fn record(id:&str,typ:&str,content:&str,proxied:bool,ttl:u64)->Value {
    // Cloudflare may omit zone_id here; zone is bound by the request path.
    json!({"id":id,"name":NAME,"type":typ,"content":content,"proxied":proxied,
        "proxiable":true,"ttl":ttl,"tags":["role:fixture"],"comment":"keep"})
}
fn check_auth(zone:&str,headers:&HeaderMap){
    assert_eq!(zone,ZONE,"wrong zone scope");
    assert_eq!(headers.get("authorization").and_then(|v|v.to_str().ok()),Some(AUTH));
}
fn check_json(headers:&HeaderMap){
    assert_eq!(headers.get("content-type").and_then(|v|v.to_str().ok()),Some("application/json"));
}
async fn owner(State(f):State<Fixture>,Path(zone):Path<String>,uri:Uri,headers:HeaderMap)->Json<Value>{
    check_auth(&zone,&headers);
    let kv=url::form_urlencoded::parse(uri.query().expect("scoped owner query").as_bytes());
    let pairs=kv.clone().count();
    let q:BTreeMap<_,_>=kv.into_owned().collect();
    assert_eq!(q.len(),pairs,"duplicate query argument");
    let mut expected=BTreeMap::from([
        ("name.exact".to_owned(),NAME.to_owned()),("per_page".to_owned(),"100".to_owned()),
        ("include_shadow_metadata".to_owned(),"true".to_owned()),
    ]);
    if f.case!=Case::ProxiedLegacy{expected.insert("page".into(),"1".into());}
    assert_eq!(q,expected,"owner scope must include both families without type/proxy filters");
    f.seen.lock().unwrap().owner_get+=1;
    let mut rows=Vec::new();
    if f.case==Case::CnameLifecycle {
        if let Some(target)=f.seen.lock().unwrap().cname_target {rows.push(record(RECORD,"CNAME",target,false,600));}
    } else if f.case!=Case::Create {rows.push(record(RECORD,"A",OLD,f.case==Case::ProxiedLegacy,1));}
    if matches!(f.case,Case::MixedGray|Case::MixedOrange){
        rows.push(record(OTHER,"AAAA","2001:db8::33",f.case==Case::MixedOrange,120));
    }
    let len=rows.len();
    let mut body=response(json!(rows));
    body["result_info"]=match f.case {
        Case::IncompleteOwner=>json!({"page":1,"count":len,"total_count":len+1,"total_pages":2}),
        Case::BadPagination=>json!({"page":1,"count":len,"total_count":"not an integer"}),
        // The official API does not guarantee the optional total_pages field.
        _=>json!({"page":1,"per_page":100,"count":len,"total_count":len}),
    };
    Json(body)
}
async fn balances(State(f):State<Fixture>,Path(zone):Path<String>,uri:Uri,headers:HeaderMap)->(StatusCode,Json<Value>){
    check_auth(&zone,&headers);
    assert_eq!(uri.query(),None,"Cloudflare returns the full zonal LB list only with no pagination params");
    f.seen.lock().unwrap().balancers_get+=1;
    match f.case {
        Case::LbDenied=>(StatusCode::FORBIDDEN,Json(json!({"success":false,"result":null,"errors":[{"code":10000,"message":"synthetic read denial"}],"messages":[]}))),
        Case::ExactGrayLb=>{
            let mut rows:Vec<_>=(0..1000).map(|i|json!({"name":format!("different-{i}.example.test"),"enabled":true,"proxied":true})).collect();
            rows.push(json!({"id":OTHER,"name":"ORIGIN.EXAMPLE.TEST.","enabled":true,"proxied":false,"ttl":60}));
            (StatusCode::OK,Json(response(json!(rows))))
        },
        _=>(StatusCode::OK,Json(response(json!([])))),
    }
}
async fn create(State(f):State<Fixture>,Path(zone):Path<String>,headers:HeaderMap,Json(body):Json<Value>)->(StatusCode,Json<Value>){
    check_auth(&zone,&headers);check_json(&headers);
    if f.case==Case::CnameLifecycle {
        assert_eq!(body,json!({"name":NAME,"type":"CNAME","content":"primary.fixture.example","ttl":600,"proxied":false}));
        let mut seen=f.seen.lock().unwrap();
        assert!(seen.owner_get>0&&seen.balancers_get>0&&seen.writes.is_empty());
        assert!(seen.cname_target.is_none());
        seen.writes.push("POST"); seen.cname_target=Some("primary.fixture.example");
        return (StatusCode::OK,Json(response(record(RECORD,"CNAME","primary.fixture.example",false,600))));
    }
    assert_eq!(f.case,Case::Create);
    assert_eq!(body,json!({"name":NAME,"type":"A","content":NEW,"ttl":600,"proxied":false}));
    let mut seen=f.seen.lock().unwrap();
    assert!(seen.owner_get>0&&seen.balancers_get>0&&seen.writes.is_empty());
    seen.writes.push("POST");
    // The official create endpoint documents status 200, not a mandatory 201.
    (StatusCode::OK,Json(response(record(RECORD,"A",NEW,false,600))))
}
async fn patch(State(f):State<Fixture>,Path((zone,id)):Path<(String,String)>,uri:Uri,headers:HeaderMap,Json(body):Json<Value>)->Json<Value>{
    check_auth(&zone,&headers);check_json(&headers);
    assert_eq!(id,RECORD,"PATCH must retain the selected record id");
    assert_eq!(uri.query(),Some("include_shadow_metadata=true"));
    if f.case==Case::CnameLifecycle {
        assert_eq!(body,json!({"content":"backup.fixture.example"}));
        let mut seen=f.seen.lock().unwrap();
        assert_eq!(seen.cname_target,Some("primary.fixture.example"));
        assert_eq!(seen.writes,["POST"]);
        seen.writes.push("PATCH"); seen.cname_target=Some("backup.fixture.example");
        return Json(response(record(RECORD,"CNAME","backup.fixture.example",false,600)));
    }
    assert_eq!(body,json!({"content":NEW}),"content-only; never send a new TTL or sibling attributes");
    let mut seen=f.seen.lock().unwrap();
    assert!(seen.owner_get>0&&seen.balancers_get>0&&seen.writes.is_empty());
    seen.writes.push("PATCH");
    Json(response(record(RECORD,"A",NEW,false,if f.case==Case::ChangedTtl{300}else{1})))
}

async fn serve(case:Case)->(String,Fixture,tokio::task::JoinHandle<()>) {
    let f=Fixture{case,seen:Arc::default()};
    let app=Router::new()
        .route("/client/v4/zones/{zone}/dns_records", get(owner).post(create))
        .route("/client/v4/zones/{zone}/dns_records/{id}", axum::routing::patch(patch))
        .route("/client/v4/zones/{zone}/load_balancers", get(balances))
        .with_state(f.clone());
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base=format!("http://{}",listener.local_addr().unwrap());
    (base,f,tokio::spawn(async move{axum::serve(listener,app).await.unwrap();}))
}
fn config()->Config{
    let mut c=crate::tests::config();c.provider=Provider::CloudflareDns;
    c.zone_id=ZONE.into();c.domain=NAME.into();c.record_id=RECORD.into();c.dns_record_type="A".into();c
}
fn client()->Client {Client::builder().no_proxy().build().unwrap()}
fn creds()->Credentials{Credentials{access_id:String::new(),secret_key:AUTH.strip_prefix("Bearer ").unwrap().into()}}

#[tokio::test]
async fn cloudflare_contract_existing_refuses_incomplete_dns_or_unproved_lb_authority() {
    for (case,expected_lb_reads) in [(Case::ExactGrayLb,2),(Case::LbDenied,2),
        (Case::IncompleteOwner,0),(Case::BadPagination,0),(Case::MixedOrange,0)] {
        let (base,f,h)=serve(case).await;
        let c=config(); let client=client();let creds=creds();
        crate::providers::with_test_provider_endpoint(base,async{
            assert!(cloudflare_read(&client,&c,&creds).await.is_err(),"{case:?}");
            assert!(lookup_dns(&client,&c,&creds,"A").await.is_err(),"{case:?}");
        }).await;
        let seen=f.seen.lock().unwrap();
        assert_eq!((seen.owner_get,seen.balancers_get),(2,expected_lb_reads),"{case:?}");
        assert!(seen.writes.is_empty());
        h.abort();
    }
}

#[tokio::test]
async fn cloudflare_contract_post_200_binds_identity_and_patch_preserves_auto_ttl() {
    let (base,f,h)=serve(Case::Create).await;
    let mut c=config(); c.record_id.clear();let client=client(); let creds=creds();
    crate::providers::with_test_provider_endpoint(base,async{
        assert!(matches!(lookup_dns(&client,&c,&creds,"A").await.unwrap(),DnsLookup::Absent));
        assert_eq!(create_dns(&client,&c,&creds,"A",NEW).await.unwrap().record_id,RECORD);
    }).await;
    assert_eq!(f.seen.lock().unwrap().writes,["POST"]);h.abort();
    for (case,ack_ok) in [(Case::Ordinary,true),(Case::MixedGray,true),(Case::ChangedTtl,false)] {
        let (base,f,h)=serve(case).await;
        let c=config();
        crate::providers::with_test_provider_endpoint(base,async{
            let observed=cloudflare_read(&client,&c,&creds).await.unwrap();
            assert_eq!((observed.target.as_str(),observed.metadata["ttl"].as_u64()),(OLD,Some(1)));
            let result=cloudflare_write(&client,&c,&creds,NEW,&observed).await;
            assert_eq!(result.is_ok(),ack_ok,"{case:?}");
            if let Err(err)=result{assert!(err.to_string().contains("TTL"));}
        }).await;
        assert_eq!(f.seen.lock().unwrap().writes,["PATCH"]);h.abort();
    }
}

#[tokio::test]
async fn cloudflare_contract_legacy_proxied_path_keeps_its_scope() {
    let (base,f,h)=serve(Case::ProxiedLegacy).await;
    let mut c=config(); c.provider=Provider::Cloudflare;
    crate::providers::with_test_provider_endpoint(base,async{
        assert_eq!(cloudflare_read(&client(),&c,&creds()).await.unwrap().target,OLD);
    }).await;
    let seen=f.seen.lock().unwrap();assert_eq!((seen.owner_get,seen.balancers_get),(1,0));
    assert!(seen.writes.is_empty());h.abort();
}

#[tokio::test]
async fn cloudflare_cname_provision_reread_and_replace_preserves_type_and_identity() {
    let (base,f,h)=serve(Case::CnameLifecycle).await;
    let mut c=config(); c.record_id.clear(); c.dns_record_type="CNAME".into();
    let old="primary.fixture.example"; let new="backup.fixture.example";
    c.origins.truncate(2); c.origins[0].target=old.into();c.origins[1].target=new.into();
    let client=client(); let creds=creds();
    crate::providers::with_test_provider_endpoint(base,async {
        assert!(matches!(lookup_dns(&client,&c,&creds,"CNAME").await.unwrap(),DnsLookup::Absent));
        let created=create_dns(&client,&c,&creds,"CNAME",old).await.unwrap();
        assert_eq!(created.record_id,RECORD); c.record_id=created.record_id;
        let before=cloudflare_read(&client,&c,&creds).await.unwrap();
        assert_eq!((before.target.as_str(),before.record_type.as_str()),(old,"CNAME"));
        cloudflare_write(&client,&c,&creds,new,&before).await.unwrap();
        for _ in 0..2 {
            let after=cloudflare_read(&client,&c,&creds).await.unwrap();
            assert_eq!((after.target.as_str(),after.record_type.as_str()),(new,"CNAME"));
            assert_eq!(after.metadata["ttl"],600);
        }
    }).await;
    let seen=f.seen.lock().unwrap();
    assert_eq!(seen.writes,["POST","PATCH"]);
    assert_eq!(seen.cname_target,Some(new));
    h.abort();
}
