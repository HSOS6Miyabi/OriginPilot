// Route 53 HTTP contract is independently frozen under tests/.
use crate::model::{Config, Credentials, Provider};
use crate::providers::{self, DiscoverInput, DnsLookup};
use reqwest::Client;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const ZONE: &str = "Z7EXAMPLEFIXTURE";
const OWNER: &str = "origin.fixture.example";
const A0: &str = "192.0.2.20";
const A1: &str = "192.0.2.21";
const DRIFT: &str = "192.0.2.89";
const AAAA: &str = "2001:db8::20";

struct Fixture {
    process: Child,
    url: String,
    http: Client,
    cfg: Config,
    creds: Credentials,
}

impl Fixture {
    fn run(case: &str) -> Self {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/route53_zone_state.py");
        let mut process = Command::new("python3").arg("-B").arg(script).arg(case)
            .stdout(Stdio::piped()).spawn().expect("start isolated Route 53 fixture");
        let mut stdout = BufReader::new(process.stdout.take().unwrap());
        let mut s = String::new();
        let port = stdout.read_line(&mut s).ok().and_then(|_| s.trim().parse::<u16>().ok())
            .filter(|p| *p != 0).unwrap_or_else(|| {
                let _ = process.kill();
                let _ = process.wait();
                panic!("fixture did not bind to a local port");
            });
        let mut cfg = crate::tests::config();
        cfg.provider = Provider::Route53;
        cfg.domain = OWNER.to_owned();
        cfg.zone_id = ZONE.to_owned();
        cfg.record_id = "A".into();
        cfg.dns_record_type = "A".into();
        cfg.origins.truncate(2);
        cfg.origins[0].target = A0.into();
        cfg.origins[1].target = A1.into();
        let creds = Credentials {access_id:"TESTFIXTUREACCESS0000".into(),secret_key:"fixtureonly-not-a-live-aws-secret".into()};
        Self {process,url:format!("http://127.0.0.1:{port}"),cfg,creds,
              http:Client::builder().no_proxy().timeout(Duration::from_secs(5)).build().unwrap()}
    }

    async fn state(&self) -> Value {
        self.http.get(format!("{}/__fixture_state",self.url)).send().await.unwrap()
            .error_for_status().unwrap().json().await.unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn row<'a>(state: &'a Value, typ: &str) -> &'a Value {
    state["rows"].as_array().unwrap().iter().find(|r| {
        r["host"].as_str().and_then(|h| h.strip_suffix('.')) == Some(OWNER) && r["typ"] == typ
    }).unwrap_or_else(|| panic!("missing {typ} from {state}"))
}

fn post(state: &Value) -> &Value {
    state["requests"].as_array().unwrap().iter().find(|r| r["method"] == "POST")
        .unwrap_or_else(|| panic!("no POST in {state}"))
}

#[tokio::test]
async fn official_route53_replace_preserves_old_ttl_exact_delete_and_aaaa_sibling() {
    let f = Fixture::run("simple");
    providers::with_test_provider_endpoint(f.url.clone(), async {
        let before = providers::read(&f.http,&f.cfg,&f.creds).await.expect("scoped read");
        assert_eq!(before.target,A0);
        providers::write(&f.http,&f.cfg,&f.creds,A1,&before).await.expect("atomic replacement");
        let after = providers::read(&f.http,&f.cfg,&f.creds).await.expect("scoped reread");
        assert_eq!(after.target,A1);
    }).await;
    let state = f.state().await;
    let changes = &post(&state)["changes"];
    assert_eq!(changes[0][0],"DELETE");
    assert_eq!(changes[0][1]["values"],json!([A0]));
    assert_eq!(changes[0][1]["ttl"],151);
    assert_eq!(changes[1][0],"CREATE");
    assert_eq!(changes[1][1],*row(&state,"A"));
    assert_eq!(row(&state,"A")["ttl"],151);
    assert_eq!(row(&state,"AAAA")["values"],json!([AAAA]));
    assert_eq!(row(&state,"AAAA")["ttl"],319);
    let queries: Vec<_> = state["requests"].as_array().unwrap().iter()
        .filter_map(|req| req.get("query")).collect();
    assert!(!queries.is_empty() && queries.iter().all(|q| q["name"] == format!("{OWNER}.") && q["type"] == "A"));
    assert_eq!(state["writes"],1);
}

#[tokio::test]
async fn official_route53_absent_is_proved_without_adopting_same_owner_aaaa() {
    let f = Fixture::run("missing");
    providers::with_test_provider_endpoint(f.url.clone(), async {
        assert!(providers::read(&f.http,&f.cfg,&f.creds).await.is_err(), "AAAA is not A");
        assert!(matches!(providers::lookup_dns(&f.http,&f.cfg,&f.creds).await.unwrap(),DnsLookup::Absent));
        let created = providers::create_dns(&f.http,&f.cfg,&f.creds,A1).await.expect("missing A created");
        assert_eq!(created.record_id,"A");
        assert_eq!(providers::read(&f.http,&f.cfg,&f.creds).await.unwrap().target,A1);
    }).await;
    let state = f.state().await;
    let changes = post(&state)["changes"].as_array().unwrap();
    assert_eq!(changes.len(),1);
    assert_eq!(changes[0][0],"CREATE");
    assert_eq!(row(&state,"AAAA")["values"],json!([AAAA]));
    assert_eq!(row(&state,"A")["ttl"],providers::NEW_DNS_TTL_SECONDS);
}

#[tokio::test]
async fn official_route53_late_edits_and_colliding_creates_never_overwrite() {
    for case in ["late-edit","late-create"] {
        let f = Fixture::run(case);
        providers::with_test_provider_endpoint(f.url.clone(), async {
            if case == "late-edit" {
                let old = providers::read(&f.http,&f.cfg,&f.creds).await.unwrap();
                assert_eq!(old.target,A0);
                assert!(providers::write(&f.http,&f.cfg,&f.creds,A1,&old).await.is_err());
            } else {
                assert!(providers::create_dns(&f.http,&f.cfg,&f.creds,A1).await.is_err());
            }
        }).await;
        let state = f.state().await;
        assert_eq!(state["writes"],0,"{case}: {state}");
        assert_eq!(state["raced"],true);
        assert_eq!(post(&state)["error"],"InvalidChangeBatch");
        assert_eq!(row(&state,"A")["values"],json!([DRIFT]));
        assert_eq!(row(&state,"A")["ttl"],222);
        assert_eq!(row(&state,"AAAA")["values"],json!([AAAA]));
    }
}

#[tokio::test]
async fn official_route53_special_rrsets_are_not_absence_and_cursor_is_complete() {
    for case in ["alias","multivalue","weighted"] {
        let f = Fixture::run(case);
        providers::with_test_provider_endpoint(f.url.clone(), async {
            assert!(providers::read(&f.http,&f.cfg,&f.creds).await.is_err(),"{case}");
            assert!(providers::lookup_dns(&f.http,&f.cfg,&f.creds).await.is_err(),"{case}");
            assert!(providers::create_dns(&f.http,&f.cfg,&f.creds,A1).await.is_err(),"{case}");
            if case == "weighted" {
                let mut input: DiscoverInput = serde_json::from_value(json!({"provider":"route53","scope":ZONE})).unwrap();
                let page = providers::discover(&f.http,&input,&f.creds).await.unwrap();
                input.cursor = page["next"].as_str().expect("three-part continuation").into();
                let last = providers::discover(&f.http,&input,&f.creds).await.unwrap();
                assert!(last["next"].is_null());
                assert!(last["items"].as_array().unwrap().iter().any(|r| r["origin_type"] == "AAAA" && r["origin"] == AAAA),
                        "{last}");
            }
        }).await;
        let state = f.state().await;
        assert!(state["requests"].as_array().unwrap().iter().all(|req| req["method"]=="GET" && req.get("error").is_none()),
                "{case}: {state}");
        assert_eq!(state["writes"],0);
        if case == "weighted" {
            assert!(state["requests"].as_array().unwrap().iter().filter_map(|x| x.get("query")).any(|q|
                q["name"] == format!("{OWNER}.") && q["type"] == "A" && q["identifier"] == "node + 099"));
        }
    }
}

#[tokio::test]
async fn official_route53_cname_provision_reread_and_replace_preserves_type_and_ttl() {
    let mut f=Fixture::run("cname-missing");
    let old="primary.fixture.example";
    let new="backup.fixture.example";
    f.cfg.record_id="CNAME".into(); f.cfg.dns_record_type="CNAME".into();
    f.cfg.origins[0].target=old.into(); f.cfg.origins[1].target=new.into();
    providers::with_test_provider_endpoint(f.url.clone(),async {
        assert!(matches!(providers::lookup_dns(&f.http,&f.cfg,&f.creds).await.unwrap(),DnsLookup::Absent));
        let created=providers::create_dns(&f.http,&f.cfg,&f.creds,old).await.unwrap();
        assert_eq!(created.record_id,"CNAME");
        let before=providers::read(&f.http,&f.cfg,&f.creds).await.unwrap();
        assert_eq!((before.target.as_str(),before.record_type.as_str()),(old,"CNAME"));
        providers::write(&f.http,&f.cfg,&f.creds,new,&before).await.unwrap();
        for _ in 0..2 {
            let after=providers::read(&f.http,&f.cfg,&f.creds).await.unwrap();
            assert_eq!((after.target.as_str(),after.record_type.as_str()),(new,"CNAME"));
        }
    }).await;
    let state=f.state().await;
    let posts:Vec<_>=state["requests"].as_array().unwrap().iter().filter(|r|r["method"]=="POST").collect();
    assert_eq!(posts.len(),2);
    assert_eq!(posts[0]["changes"][0][0],"CREATE");
    assert_eq!(posts[1]["changes"][0][0],"DELETE");
    assert_eq!(posts[1]["changes"][1][0],"CREATE");
    assert_eq!(posts[1]["changes"][0][1]["values"],json!([format!("{old}.")]));
    assert_eq!(row(&state,"CNAME")["values"],json!([format!("{new}.")]));
    assert_eq!(row(&state,"CNAME")["ttl"],providers::NEW_DNS_TTL_SECONDS);
    assert_eq!(state["writes"],2);
}
