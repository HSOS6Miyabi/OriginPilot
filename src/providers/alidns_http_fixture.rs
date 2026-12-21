//! Independently described in tests/contracts/alidns-public-api.md.
//! This fixture exercises only loopback HTTP and does not validate signatures.

use super::*;
use axum::{extract::State,http::{HeaderMap,StatusCode,Uri},routing::post,Json,Router};
use std::{collections::BTreeMap,sync::Arc};
use tokio::sync::Mutex;

const LIST:&str="DescribeDomainRecords";
const ADD:&str="AddDomainRecord";
const UPDATE:&str="UpdateDomainRecord";
const ZONE:&str="example.com";
const IPV4_OLD:&str="192.0.2.1";
const IPV4_NEW:&str="192.0.2.2";
const IPV6_OLD:&str="2001:db8::1";
const IPV6_NEW:&str="2001:db8::2";
// A vendor ID is a JSON string, not a JavaScript-safe integer.
const EXISTING:&str="99900000000000001";
const IPV6_EXISTING:&str="99900000000000002";
const CREATED:&str="99900000000000003";

#[derive(Clone,Copy,Debug)]
enum Mode { Permit, Denied, Incomplete, WrongPage, WrongAck }

struct Fixture {
    flags:Mode,
    resources:Vec<Value>,
    actions:Vec<String>,
}

fn row(label:&str,typ:&str,value:&str,id:&str,ttl:u64)->Value {
    json!({
        "Status":"Enable","Type":typ,"Remark":"fixture","TTL":ttl,"RecordId":id,
        "Priority":0,"RR":label,"DomainName":ZONE,"Weight":1,"Value":value,
        "Line":"default","Locked":false,"CreateTimestamp":1797630000000i64,
        "UpdateTimestamp":1797630000000i64,"LbaStatus":false,
    })
}

async fn alidns_rpc(
    State(state):State<Arc<Mutex<Fixture>>>, headers:HeaderMap, uri:Uri,
)->(StatusCode,Json<Value>) {
    let action=headers["x-acs-action"].to_str().unwrap();
    assert_eq!(headers["x-acs-version"],"2015-01-09");
    assert_eq!(uri.path(),"/");
    let query=uri.query().unwrap_or_default();
    let mut params=BTreeMap::new();
    for (k,v) in url::form_urlencoded::parse(query.as_bytes()) {
        assert!(params.insert(k.into_owned(),v.into_owned()).is_none(),"duplicate RPC field");
    }
    let field=|name:&str|params.get(name).map(String::as_str).unwrap_or("");
    let mut state=state.lock().await;
    state.actions.push(action.to_owned());
    let request_id=format!("fixture-{}",state.actions.len());
    if matches!(state.flags,Mode::Denied) {
        return (StatusCode::FORBIDDEN,Json(json!({
            "Code":"Forbidden.RAM","Message":"Synthetic denial of this scoped operation","RequestId":request_id,
        })));
    }
    let reply=match action {
        LIST=>{
            assert_eq!(field("DomainName"),ZONE);
            assert!(!field("RRKeyWord").is_empty());
            // An absence proof must not hide conflicting kinds, lines or status.
            for mask in ["Type","TypeKeyWord","Line","Status","ValueKeyWord","KeyWord"] {
                assert!(!params.contains_key(mask),"absence proof narrowed by {mask}");
            }
            let page:usize=field("PageNumber").parse().unwrap_or(1);
            let size:usize=field("PageSize").parse().unwrap_or(20);
            assert!((1..=500).contains(&size));
            assert!(page>0);
            let keyword=field("RRKeyWord").to_ascii_lowercase();
            let exact=field("SearchMode")=="COMBINATION";
            let mut filtered:Vec<Value>=state.resources.iter().filter(|r|{
                let label=r["RR"].as_str().unwrap().to_ascii_lowercase();
                if exact {label==keyword} else {label.contains(&keyword)}
            }).cloned().collect();
            if matches!(state.flags,Mode::Incomplete) {
                // A synthetically dense owner renders more applicable rows on
                // the next page. Page one alone cannot authorize creation.
                filtered=(0..=size).map(|i|row(&keyword,"TXT","validation",&format!("fixture-{i}"),600)).collect();
            }
            let total=filtered.len();
            let rows:Vec<_>=filtered.into_iter().skip((page-1)*size).take(size).collect();
            let returned_page=if matches!(state.flags,Mode::WrongPage) {page+1}else{page};
            json!({"TotalCount":total,"PageSize":size,"PageNumber":returned_page,
                "DomainRecords":{"Record":rows},"RequestId":request_id})
        },
        ADD if field("Type")=="CNAME"=>{
            assert_eq!(field("DomainName"),ZONE);
            assert_eq!(field("RR"),"www");
            assert_eq!(field("Value"),"primary.fixture.example");
            assert_eq!(field("Line"),"default");
            assert_eq!(field("TTL"),"600");
            assert!(!params.contains_key("RecordId"));
            assert!(state.resources.iter().all(|r|r["RR"]!="www"));
            state.resources.push(row("www","CNAME","primary.fixture.example",CREATED,600));
            json!({"RecordId":CREATED,"RequestId":request_id})
        },
        ADD=>{
            assert_eq!(field("DomainName"),ZONE);
            assert_eq!(field("RR"),"@","apex is an explicit @ RPC field");
            assert_eq!(field("Type"),"AAAA");
            assert_eq!(field("Value"),IPV6_NEW);
            assert!(matches!(field("Line"),""|"default"));
            assert!(matches!(field("TTL"),""|"600"));
            assert!(!params.contains_key("RecordId"));
            assert!(!state.resources.iter().any(|r|r["RR"]=="@"&&r["Type"]=="AAAA"));
            state.resources.push(row("@","AAAA",IPV6_NEW,CREATED,600));
            json!({"RecordId":CREATED,"RequestId":request_id})
        },
        UPDATE if field("Type")=="CNAME"=>{
            assert_eq!(field("RecordId"),CREATED);
            assert_eq!(field("RR"),"www");
            assert_eq!(field("Value"),"backup.fixture.example");
            assert_eq!(field("TTL"),"600");
            assert_eq!(field("Line"),"default");
            let record=state.resources.iter_mut().find(|r|r["RecordId"]==CREATED).unwrap();
            assert_eq!(record["Value"],"primary.fixture.example");
            record["Value"]=json!("backup.fixture.example");
            json!({"RecordId":CREATED,"RequestId":request_id})
        },
        UPDATE=>{
            assert_eq!(field("RecordId"),EXISTING);
            assert_eq!(field("RR"),"www");
            assert_eq!(field("Type"),"A");
            assert_eq!(field("Value"),IPV4_NEW);
            assert_eq!(field("TTL"),"900","omit/reset of prior TTL is not a preserving update");
            assert_eq!(field("Line"),"default");
            let record=state.resources.iter_mut().find(|r|r["RecordId"]==EXISTING).unwrap();
            assert_eq!(record["Value"],IPV4_OLD);
            record["Value"]=json!(IPV4_NEW);
            let acknowledged=if matches!(state.flags,Mode::WrongAck){IPV6_EXISTING}else{EXISTING};
            json!({"RecordId":acknowledged,"RequestId":request_id})
        },
        _=>panic!("undocumented RPC operation in this fixture: {action}"),
    };
    (StatusCode::OK,Json(reply))
}

async fn start(flags:Mode,resources:Vec<Value>)->(Arc<Mutex<Fixture>>,String,tokio::task::JoinHandle<()>) {
    let state=Arc::new(Mutex::new(Fixture{flags,resources,actions:Vec::new()}));
    let router=Router::new().route("/",post(alidns_rpc)).with_state(state.clone());
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base=format!("http://{}",listener.local_addr().unwrap());
    let task=tokio::spawn(async move{axum::serve(listener,router).await.unwrap()});
    (state,base,task)
}

fn client()->Client {
    Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(3)).build().unwrap()
}
fn credentials()->Credentials {
    Credentials{access_id:"ONLY_LOOPBACK_FIXTURE".into(),secret_key:"not-a-real-secret".into()}
}
fn config(domain:&str,typ:&str)->Config {
    let mut c=crate::tests::config();
    c.provider=Provider::AlibabaDns;
    c.mode=crate::model::Mode::Automatic;
    c.domain=domain.into();c.zone_id=ZONE.into();c.dns_record_type=typ.into();c.record_id.clear();
    c.origins.truncate(2);
    let pair=if typ=="AAAA" {[IPV6_OLD,IPV6_NEW]}else{[IPV4_OLD,IPV4_NEW]};
    for (o,target) in c.origins.iter_mut().zip(pair) {o.target=target.into();}
    c
}

async fn update_once(flags:Mode) {
    let (state,base,task)=start(flags,vec![
        row("www","A",IPV4_OLD,EXISTING,900),
        row("www","AAAA",IPV6_OLD,IPV6_EXISTING,600),
    ]).await;
    with_test_provider_endpoint(base,async {
        let client=client();
        let creds=credentials();
        let mut cfg=config("www.example.com","A");
        let DnsLookup::Found{record_id,observed}=lookup_dns(&client,&cfg,&creds).await.unwrap() else{panic!("A record must exist")};
        assert_eq!(record_id,EXISTING);assert_eq!(observed.target,IPV4_OLD);
        cfg.record_id=record_id;
        let request=write(&client,&cfg,&creds,IPV4_NEW,&observed).await;
        if matches!(flags,Mode::WrongAck){assert!(request.is_err());}
        else {assert_eq!(request.unwrap(),"fixture-2");}
        let DnsLookup::Found{record_id,observed}=lookup_dns(&client,&cfg,&creds).await.unwrap() else{panic!("A record must still exist")};
        assert_eq!(record_id,EXISTING);assert_eq!(observed.target,IPV4_NEW);
        let records=&state.lock().await.resources;
        assert_eq!(records[0]["TTL"],900);
        assert_eq!(records[1]["RecordId"],IPV6_EXISTING);
        assert_eq!(records[1]["Value"],IPV6_OLD);
    }).await;
    assert_eq!(state.lock().await.actions,&[LIST,UPDATE,LIST]);
    task.abort();
}

#[tokio::test]
async fn alidns_updates_the_original_a_and_keeps_ipv6_ttl_and_line_intact() {
    update_once(Mode::Permit).await;
}

#[tokio::test]
async fn alidns_rejects_wrong_ack_id_even_if_the_backend_changed_the_value() {
    update_once(Mode::WrongAck).await;
}

#[tokio::test]
async fn alidns_provisions_only_missing_aaaa_at_apex_without_touching_a() {
    let (state,base,task)=start(Mode::Permit,vec![row("@","A",IPV4_OLD,EXISTING,900)]).await;
    with_test_provider_endpoint(base,async {
        let client=client();
        let creds=credentials();
        let mut cfg=config("example.com","AAAA");
        assert!(matches!(lookup_dns(&client,&cfg,&creds).await.unwrap(),DnsLookup::Absent));
        let created=create_dns(&client,&cfg,&creds,IPV6_NEW).await.unwrap();
        assert_eq!(created.record_id,CREATED);assert_eq!(created.request_id,"fixture-3");
        cfg.record_id=created.record_id;
        let DnsLookup::Found{record_id,observed}=lookup_dns(&client,&cfg,&creds).await.unwrap() else{panic!("AAAA record must be listed after creation")};
        assert_eq!(record_id,CREATED);
        assert_eq!(observed.target,IPV6_NEW);
        let records=&state.lock().await.resources;
        assert_eq!(records[0]["RecordId"],EXISTING);assert_eq!(records[0]["Value"],IPV4_OLD);
        assert_eq!(records[1]["TTL"],600);assert_eq!(records[1]["Line"],"default");
    }).await;
    assert_eq!(state.lock().await.actions,&[LIST,LIST,ADD,LIST]);
    task.abort();
}

async fn reject_create(flags:Mode,resources:Vec<Value>) {
    let (state,base,task)=start(flags,resources).await;
    with_test_provider_endpoint(base,async{
        let result=create_dns(&client(),&config("example.com","AAAA"),&credentials(),IPV6_NEW).await;
        assert!(result.is_err(),"unexpectedly authorized creation: {result:?}");
    }).await;
    assert_eq!(state.lock().await.actions,&[LIST]);
    task.abort();
}

#[tokio::test]
async fn alidns_rbac_failure_and_incomplete_or_wrong_page_are_not_absence() {
    for mode in [Mode::Denied,Mode::Incomplete,Mode::WrongPage] {
        reject_create(mode,Vec::new()).await;
    }
}

#[tokio::test]
async fn alidns_special_line_lock_disabled_and_cname_conflict_do_not_create() {
    let base=row("@","AAAA",IPV6_OLD,IPV6_EXISTING,600);
    for (field,value) in [
        ("Line",json!("cn_mobile_anhui")),("Locked",json!(true)),
        ("Status",json!("Disable")),("LbaStatus",json!(true)),
    ] {
        let mut unsafe_row=base.clone();
        unsafe_row[field]=value;
        reject_create(Mode::Permit,vec![unsafe_row]).await;
    }
    reject_create(Mode::Permit,vec![row("@","CNAME","alias.example.net",EXISTING,600)]).await;
}

#[tokio::test]
async fn alidns_cname_provision_reread_and_replace_preserves_type_and_identity() {
    let (state,base,task)=start(Mode::Permit,vec![]).await;
    with_test_provider_endpoint(base,async {
        let client=client(); let creds=credentials();
        let mut cfg=config("www.example.com","CNAME");
        let old="primary.fixture.example"; let new="backup.fixture.example";
        cfg.origins[0].target=old.into(); cfg.origins[1].target=new.into();
        assert!(matches!(lookup_dns(&client,&cfg,&creds).await.unwrap(),DnsLookup::Absent));
        let created=create_dns(&client,&cfg,&creds,old).await.unwrap();
        assert_eq!(created.record_id,CREATED);
        cfg.record_id=created.record_id;
        let DnsLookup::Found{record_id,observed}=lookup_dns(&client,&cfg,&creds).await.unwrap() else{panic!("CNAME not visible")};
        assert_eq!(record_id,CREATED);
        assert_eq!((observed.target.as_str(),observed.record_type.as_str()),(old,"CNAME"));
        write(&client,&cfg,&creds,new,&observed).await.unwrap();
        for _ in 0..2 {
            let DnsLookup::Found{record_id,observed}=lookup_dns(&client,&cfg,&creds).await.unwrap() else{panic!("CNAME lost")};
            assert_eq!(record_id,CREATED);
            assert_eq!((observed.target.as_str(),observed.record_type.as_str()),(new,"CNAME"));
        }
    }).await;
    let guard=state.lock().await;
    assert_eq!(guard.actions,&[LIST,LIST,ADD,LIST,UPDATE,LIST,LIST]);
    assert_eq!(guard.resources,vec![row("www","CNAME","backup.fixture.example",CREATED,600)]);
    task.abort();
}
