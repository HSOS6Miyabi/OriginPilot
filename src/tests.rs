use super::*;
use reqwest::header::{HeaderMap,HeaderValue};
use std::sync::atomic::{AtomicUsize,Ordering};
fn condition(kind:ConditionKind)->Condition{Condition{kind,name:"x-maintenance".into(),value:"true".into(),min:500,max:599,milliseconds:1000}}
pub(crate) fn config()->Config {Config {name:"test".into(),website:String::new(),domain:"www.example.com".into(),provider:Provider::Edgeone,mode:Mode::Simulation,ddns:None,allow_overwrite:false,origin_mode:OriginMode::Direct,origin_group_id:String::new(),enabled:true,zone_id:"zone-test".into(),record_id:String::new(),dns_record_type:String::new(),region:"cn-hangzhou".into(),origin_host:String::new(),public_url:String::new(),public_target:String::new(),interval:5,timeout:2,failure_count:2,recovery_count:2,recovery_seconds:10,dwell_seconds:10,retry_seconds:10,confirm_seconds:30,origins:(0..3).map(|i|Origin{id:id(),name:format!("P{}",i+1),target:format!("192.0.2.{}",i+1),upstream_ports:UpstreamPorts::default(),health_url:"http://127.0.0.1:1/health".into(),members:vec![],min_healthy:1,priority:None,connect_mode:ConnectionMode::Direct,connect_ip:String::new(),host_header:String::new(),status_min:200,status_max:299,body_contains:String::new(),failure_conditions:vec![condition(ConditionKind::HttpStatusOrTransport),condition(ConditionKind::HeaderNotEqualsOrNoResponse)]}).collect()}}
fn sample(ts:i64,ok:bool,eligible:bool)->Sample{Sample{ts,ok,eligible,latency:12,status_code:if ok{200}else{503},detail:String::new(),conditions:vec![]}}
fn update(rt:&mut Runtime,cfg:&Config,i:usize,ts:i64,ok:bool,eligible:bool){rt.health.entry(cfg.origins[i].id.clone()).or_default().observe(sample(ts,ok,eligible),cfg);}
#[test]fn all_conditions_are_required(){let c=config();let o=&c.origins[0];let mut h=HeaderMap::new();h.insert("x-maintenance",HeaderValue::from_static("true"));let result=engine::evaluate(o,503,Some(&h),b"",false,false,false,20,"503".into());assert!(!result.ok&&!result.eligible);assert_eq!(result.conditions,vec![true,false]);let result=engine::evaluate(o,503,Some(&HeaderMap::new()),b"",false,false,false,20,"503".into());assert!(!result.ok&&result.eligible);let result=engine::evaluate(o,0,None,b"",false,false,true,20,"timeout".into());assert!(result.eligible);let result=engine::evaluate(o,200,Some(&HeaderMap::new()),b"",false,false,false,20,"200".into());assert!(result.ok&&!result.eligible);}
#[test]fn suppression_resets_failure_streak(){let c=config();let mut r=Runtime{active:Some(c.origins[0].id.clone()),..Default::default()};for t in [100,105]{update(&mut r,&c,1,t,true,false);update(&mut r,&c,2,t,true,false);}update(&mut r,&c,0,100,false,true);update(&mut r,&c,0,105,false,false);assert_eq!(r.health[&c.origins[0].id].status,HealthStatus::Suppressed);assert_eq!(r.health[&c.origins[0].id].failures,0);update(&mut r,&c,0,110,false,true);assert!(!matches!(decide(&c,&r,110),Decision::Switch(_)));update(&mut r,&c,0,115,false,true);assert_eq!(decide(&c,&r,115),Decision::Switch(c.origins[1].id.clone()));}
#[test]fn cascade_and_preferred_return(){let c=config();let mut r=Runtime{active:Some(c.origins[0].id.clone()),..Default::default()};for t in [100,105]{update(&mut r,&c,0,t,false,true);update(&mut r,&c,1,t,false,true);update(&mut r,&c,2,t,true,false);}assert_eq!(decide(&c,&r,105),Decision::Switch(c.origins[2].id.clone()));r.active=Some(c.origins[2].id.clone());r.last_switch=105;for t in [110,115,120]{update(&mut r,&c,1,t,true,false);update(&mut r,&c,2,t,true,false);}assert_eq!(decide(&c,&r,120),Decision::Switch(c.origins[1].id.clone()));r.active=Some(c.origins[1].id.clone());r.last_switch=120;for t in [125,130,135]{update(&mut r,&c,0,t,true,false);update(&mut r,&c,1,t,true,false);}assert_eq!(decide(&c,&r,135),Decision::Switch(c.origins[0].id.clone()));r.active=Some(c.origins[0].id.clone());assert_eq!(decide(&c,&r,135),Decision::Stay);}
#[test]fn refuses_unknown_and_all_down(){let c=config();let mut r=Runtime{active:Some(c.origins[0].id.clone()),..Default::default()};for t in [100,105]{for i in 0..3{update(&mut r,&c,i,t,false,true);}}assert_eq!(decide(&c,&r,105),Decision::NoHealthy);update(&mut r,&c,1,110,true,false);assert_eq!(decide(&c,&r,110),Decision::NoHealthy);r.pending=Some(Pending{from:c.origins[0].id.clone(),to:c.origins[1].id.clone(),since:110,request_id:"test".into()});assert_eq!(decide(&c,&r,110),Decision::Wait);}
#[tokio::test]async fn actual_http_checks(){let state=Arc::new(AtomicUsize::new(0));let route=axum::Router::new().route("/health",axum::routing::get({let state=state.clone();move||{let n=state.load(Ordering::SeqCst);async move{let mut h=HeaderMap::new();if n==1{h.insert("x-maintenance",HeaderValue::from_static("true"));}(if n==0{StatusCode::OK}else{StatusCode::SERVICE_UNAVAILABLE},h,"test")}}}));let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let addr=listener.local_addr().unwrap();let task=tokio::spawn(async move{axum::serve(listener,route).await.unwrap()});let mut c=config();c.origins[0].health_url=format!("http://unresolvable.invalid:{}/health", addr.port());c.origins[0].target=addr.ip().to_string();let p=engine::Prober::new().unwrap();assert!(p.check(&c.origins[0],2).await.ok);state.store(1,Ordering::SeqCst);let s=p.check(&c.origins[0],2).await;assert!(!s.ok&&!s.eligible);state.store(2,Ordering::SeqCst);let s=p.check(&c.origins[0],2).await;assert!(!s.ok&&s.eligible);task.abort();}
async fn db_contract(kind:&str,url:&str){
    sqlx::any::install_default_drivers();
    let db=Db::connect(kind,url).await.unwrap();
    let mut c=config();
    c.zone_id=format!("zone-{}",id());
    let mut s=Site{id:id(),config:c,runtime:Runtime::default(),has_credentials:false};
    db.create(&s,"").await.unwrap();
    let mut u=Site{id:id(),config:s.config.clone(),runtime:Runtime::default(),has_credentials:false};
    let mut v=Site{id:id(),config:s.config.clone(),runtime:Runtime::default(),has_credentials:false};
    let account_a=format!("alice-{}",id());let account_b=format!("bob-{}",id());
    u.config.enabled=false;v.config.enabled=false;
    db.create_owned(&u,"",&account_a).await.unwrap();
    db.create_owned(&v,"",&account_b).await.unwrap();
    u.runtime.last_cycle=now();u.runtime.last_switch=now()-10;
    db.commit(&u.id,&u.runtime,&[("@public".into(),sample(now(),true,false))],&[Event::new(&u.id,"test","owner A")]).await.unwrap();
    assert_eq!(db.account_site_counts().await.unwrap().get(&account_a),Some(&1));
    assert_eq!(db.schedules().await.unwrap().iter().find(|s|s.id==u.id).unwrap().owner,account_a);
    db.reset_owned_runtime(&account_a).await.unwrap();
    let reset=db.get(&u.id).await.unwrap().unwrap().0.runtime;
    assert_eq!(reset.last_cycle,0);assert_eq!(reset.last_switch,u.runtime.last_switch);assert_eq!(reset.status,"paused");
    assert_eq!(db.delete_owned(&account_a).await.unwrap(),1);
    assert!(db.get(&u.id).await.unwrap().is_none());
    assert!(db.report(&u.id,1).await.unwrap().buckets.is_empty());
    assert!(db.report(&u.id,1).await.unwrap().events.is_empty());
    assert!(db.get(&v.id).await.unwrap().is_some());assert!(db.get(&s.id).await.unwrap().is_some());
    db.delete_owned(&account_b).await.unwrap();
    let schedule=db.schedules().await.unwrap().into_iter().find(|row|row.id==s.id).unwrap();
    assert!(schedule.enabled&&!schedule.pending);
    assert_eq!(schedule.interval,s.config.interval);
    let t=now()-5;
    let samples=vec![("@public".into(),sample(t,true,false)),("@public".into(),sample(t+1,false,false)),("@public".into(),sample(t+2,false,true))];
    db.commit(&s.id,&s.runtime,&samples,&[Event::new(&s.id,"test","test")]).await.unwrap();
    let report=db.report(&s.id,1).await.unwrap();
    assert_eq!(report.buckets.iter().map(|b|b.total).sum::<i64>(),3);
    assert_eq!(report.buckets.iter().map(|b|b.passed).sum::<i64>(),1);
    assert_eq!(report.buckets.iter().map(|b|b.eligible).sum::<i64>(),1);
    assert_eq!(db.events(Some(&s.id),t,10).await.unwrap().len(),1);
    assert!(db.get(&s.id).await.unwrap().is_some());

    s.config.enabled=false;
    s.runtime.last_cycle=t;
    s.runtime.last_cloud_attempt=t+1;
    s.runtime.pending=Some(Pending{from:"a".into(),to:"b".into(),since:t,request_id:"test".into()});
    db.update(&s,"").await.unwrap();
    let schedule=db.schedules().await.unwrap().into_iter().find(|row|row.id==s.id).unwrap();
    assert!(!schedule.enabled&&schedule.pending);
    assert_eq!((schedule.last_cycle,schedule.last_cloud_attempt),(t,t+1));

    let rows:Vec<_>=(0..101).map(|i|(format!("origin-{i}"),sample(t,true,false))).collect();
    let events:Vec<_>=(0..101).map(|i|Event::new(&s.id,"test",format!("event-{i}"))).collect();
    db.commit(&s.id,&s.runtime,&rows,&events).await.unwrap();
    db.commit(&s.id,&s.runtime,&rows,&[]).await.unwrap();
    let report=db.report(&s.id,1).await.unwrap();
    assert_eq!(report.buckets.iter().map(|b|b.total).sum::<i64>(),104);
    assert_eq!(report.events.len(),102);

    let duplicate=vec![Event::new(&s.id,"test","new"),events[0].clone()];
    assert!(db.commit(&s.id,&Runtime::default(),&[("rollback".into(),sample(t,true,false))],&duplicate).await.is_err());
    let report=db.report(&s.id,1).await.unwrap();
    assert!(report.buckets.iter().all(|b|b.origin_id!="rollback"));
    assert_eq!(report.events.len(),102);
    assert!(db.get(&s.id).await.unwrap().unwrap().0.runtime.pending.is_some());
    let worker=db.clone();
    assert!(worker.schedules().await.unwrap().iter().any(|r|r.id==s.id&&r.pending));
    s.runtime.pending=None;
    s.runtime.last_cycle=t+2;
    worker.commit(&s.id,&s.runtime,&[],&[]).await.unwrap();
    let schedule=db.schedules().await.unwrap().into_iter().find(|row|row.id==s.id).unwrap();
    assert!(!schedule.pending);
    assert_eq!(schedule.last_cycle,t+2);
    let old=now()-(db.retention().await.unwrap()+1)*86400;
    let expired_samples:Vec<_>=(0..1300).map(|i|("expired".into(),sample(old+i,true,false))).collect();
    let expired_events:Vec<_>=(0..1300).map(|i| {
        let mut event=Event::new(&s.id,"test","expired");
        event.ts=old+i;
        event
    }).collect();
    db.commit(&s.id,&s.runtime,&expired_samples,&expired_events).await.unwrap();
    db.prune().await.unwrap();
    let checks:i64=sqlx::query_scalar(if kind=="postgresql" {"SELECT COUNT(*) FROM op_checks_readable WHERE site_id=$1"} else {"SELECT COUNT(*) FROM op_checks WHERE site_id=$1"}).bind(&s.id).fetch_one(&db.pool).await.unwrap();
    let events:i64=sqlx::query_scalar("SELECT COUNT(*) FROM op_events WHERE site_id=$1").bind(&s.id).fetch_one(&db.pool).await.unwrap();
    assert_eq!((checks,events),(104,102));
    db.delete(&s.id).await.unwrap();
    assert!(db.get(&s.id).await.unwrap().is_none());
    assert!(worker.schedules().await.unwrap().iter().all(|r|r.id!=s.id));
}
#[tokio::test]async fn sqlite_contract(){db_contract("sqlite","sqlite::memory:").await;}
#[tokio::test]async fn postgres_contract(){if let Ok(url)=std::env::var("TEST_POSTGRES_URL"){db_contract("postgresql",&url).await;}else{eprintln!("TEST_POSTGRES_URL is not configured");}}
#[test]fn encrypted_credentials(){let v=Vault::new(&[7;32]).unwrap();let a=v.seal("site-a","private-value").unwrap();assert_eq!(v.open("site-a",&a).unwrap(),"private-value");assert!(v.open("site-b",&a).is_err());assert_ne!(a,v.seal("site-a","private-value").unwrap());}

#[test]
fn direct_connection_config_validation() {
    let mut c=config();
    for o in &mut c.origins { o.health_url="https://www.example.com/health".into(); }
    assert!(c.validate(&Credentials::default()).is_ok());
    let u= url::Url::parse(&c.origins[0].health_url).unwrap();
    assert_eq!(c.origins[0].connection_target(&u).unwrap(),"192.0.2.1");
    c.origins[0].connect_ip="192.0.2.42".into();
    assert_eq!(c.origins[0].connection_target(&u).unwrap(),"192.0.2.42");
    c.origins[0].connect_mode=ConnectionMode::Independent;
    assert!(c.validate(&Credentials::default()).is_err());
    c.origins[0].connect_ip.clear();
    assert!(c.validate(&Credentials::default()).is_err());
    c.origins[0].health_url="https://health-primary.example.net/health".into();
    assert!(c.validate(&Credentials::default()).is_ok());
    c.origins[0].connect_mode=ConnectionMode::Direct;
    c.origins[0].health_url="http://192.0.2.10/health".into();
    assert!(c.validate(&Credentials::default()).is_err());
    c.origins[0].health_url="https://www.example.com/health".into();
    c.origins[0].connect_ip=c.origins[1].target.clone();
    assert!(c.validate(&Credentials::default()).is_err());
    assert!(!allowed_probe_ip("169.254.169.254".parse().unwrap()));
    assert!(!allowed_probe_ip("::ffff:169.254.169.254".parse().unwrap()));
}

#[test]
fn restart_requires_fresh_health_and_preserves_pending() {
    let c=config();
    let mut r=Runtime{active:Some(c.origins[2].id.clone()),last_switch:100,last_cloud:110,last_cloud_attempt:110,..Default::default()};
    for t in [100,105,110] { for i in 0..3 { update(&mut r,&c,i,t,true,false); } }
    r.reset_observations();
    assert_eq!(r.last_cloud_attempt,0);
    assert_eq!(r.last_switch,100);
    assert_eq!(decide(&c,&r,111),Decision::Wait);
    for t in [115,120,125] { for i in 0..3 { update(&mut r,&c,i,t,true,false); } }
    assert_eq!(decide(&c,&r,125),Decision::Switch(c.origins[0].id.clone()));
    r.pending=Some(Pending{from:c.origins[2].id.clone(),to:c.origins[0].id.clone(),since:125,request_id:"request".into()});
    r.reset_observations();
    assert!(r.pending.is_some());
    assert_eq!(decide(&c,&r,130),Decision::Wait);
}
#[tokio::test]
async fn migrates_existing_sqlite() {
    sqlx::any::install_default_drivers();
    let dir=std::env::temp_dir().join(format!("originpilot-{}",id()));
    std::fs::create_dir(&dir).unwrap();
    let url=crate::db::sqlite_setup_url(&dir.join("database.sqlite")).unwrap();
    let db=Db::connect("sqlite",&url).await.unwrap();
    let version:i64=sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(&db.pool).await.unwrap();
    assert_eq!(version,7);
    sqlx::query("DROP INDEX op_checks_site_time").execute(&db.pool).await.unwrap();
    sqlx::query("DROP INDEX op_checks_public_metrics").execute(&db.pool).await.unwrap();
    sqlx::query("DROP TABLE op_schema_version").execute(&db.pool).await.unwrap();
    db.set_retention(42).await.unwrap();
    db.pool.close().await;
    let db=Db::connect("sqlite",&url).await.unwrap();
    assert_eq!(db.retention().await.unwrap(),42);
    let public_index:i64=sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='op_checks_public_metrics'").fetch_one(&db.pool).await.unwrap();
    assert_eq!(public_index,1);
    let version:i64=sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(&db.pool).await.unwrap();
    assert_eq!(version,7);
    sqlx::query("DROP INDEX op_checks_public_metrics").execute(&db.pool).await.unwrap();
    sqlx::query("CREATE INDEX op_checks_public_time ON op_checks(ts,site_id) WHERE origin_id='@public'").execute(&db.pool).await.unwrap();
    sqlx::query("UPDATE op_schema_version SET version=4 WHERE id=1").execute(&db.pool).await.unwrap();
    db.pool.close().await;
    let db=Db::connect("sqlite",&url).await.unwrap();
    let indexes:Vec<String>=sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='index' AND name IN ('op_checks_public_time','op_checks_public_metrics')").fetch_all(&db.pool).await.unwrap();
    assert_eq!(indexes,vec!["op_checks_public_metrics".to_owned()]);
    assert_eq!(db.retention().await.unwrap(),42);
    // A version-six DNS-only site retains its owner, configuration and history.
    let mut cfg=config();cfg.provider=Provider::CloudflareDns;cfg.zone_id="a".repeat(32);cfg.record_id="b".repeat(32);
    let s=Site{id:id(),config:cfg.clone(),runtime:Runtime::default(),has_credentials:false};
    db.create_owned(&s,"","alice").await.unwrap();
    let old_key=format!("user:alice:cloudflare:{}:{}",cfg.zone_id,cfg.domain);
    sqlx::query("UPDATE op_sites SET resource_key=$1 WHERE id=$2").bind(old_key).bind(&s.id).execute(&db.pool).await.unwrap();
    db.commit(&s.id,&s.runtime,&[("@public".into(),sample(now(),true,false))],&[]).await.unwrap();
    sqlx::query("UPDATE op_schema_version SET version=6 WHERE id=1").execute(&db.pool).await.unwrap();
    db.pool.close().await;
    let db=Db::connect("sqlite",&url).await.unwrap();
    let key:String=sqlx::query_scalar("SELECT resource_key FROM op_sites WHERE id=$1").bind(&s.id).fetch_one(&db.pool).await.unwrap();
    assert_eq!(key,format!("user:alice:{}",cfg.resource_key()));
    assert_eq!(db.owner(&s.id).await.unwrap().as_deref(),Some("alice"));
    assert_eq!(db.report(&s.id,1).await.unwrap().buckets.len(),1);
    assert_eq!(db.get(&s.id).await.unwrap().unwrap().0.config.dns_type(),Some("A"));
    cfg.record_id="c".repeat(32);
    for(i,o)in cfg.origins.iter_mut().enumerate(){o.target=format!("2001:db8::{}",i+1);}
    let v6=Site{id:id(),config:cfg,runtime:Runtime::default(),has_credentials:false};
    db.create_owned(&v6,"","alice").await.unwrap();
    assert!(db.create_owned(&Site{id:id(),..v6.clone()},"","alice").await.is_err());
    db.pool.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn multiple_websites_and_providers_have_distinct_resources(){
    let mut c=config();
    c.origins.iter_mut().for_each(|o|o.health_url="https://www.example.com/health".into());
    let mut keys=std::collections::HashSet::new();
    for provider in [Provider::Edgeone,Provider::Esa,Provider::TencentCdn,Provider::AlibabaCdn]{
        c.provider=provider;c.record_id="42".into();c.website="Production".into();
        if provider==Provider::Esa{c.zone_id="12".into();}
        assert!(c.validate(&Credentials::default()).is_ok());
        assert!(keys.insert(c.resource_key()));
    }
    c.domain="api.example.com".into();
    assert!(keys.insert(c.resource_key()));
    c.public_url="https://api.example.com/health".into();
    c.public_target="cdn.example.net".into();
    assert!(c.validate(&Credentials::default()).is_ok());
    c.public_target="api.example.com".into();
    assert!(c.validate(&Credentials::default()).is_err());
}

#[test]
fn extended_provider_credentials_and_resource_keys(){
    let mut c=config();
    for o in &mut c.origins{o.health_url="https://www.example.com/health".into();}
    c.provider=Provider::Cloudflare;c.zone_id="a".repeat(32);c.mode=Mode::Automatic;
    let token=Credentials{access_id:String::new(),secret_key:"token-value".into()};
    assert!(c.validate(&token).is_ok());
    assert!(c.validate(&Credentials::default()).is_err());
    let key=c.resource_key();
    c.origins[0].target="2001:db8::1".into();assert!(c.validate(&token).is_err());
    c.origins[0].target="192.0.2.1".into();
    c.provider=Provider::Bunny;c.record_id="00042".into();assert!(c.validate(&token).is_ok());
    assert_eq!(c.resource_key(),"bunny:42");assert_ne!(key,c.resource_key());
    c.provider=Provider::Cloudfront;c.zone_id="E123ABC".into();
    let ak=Credentials{access_id:"TESTKEY".into(),secret_key:"test-secret".into()};
    assert!(c.validate(&ak).is_err());
    for (i,o) in c.origins.iter_mut().enumerate(){o.target=format!("origin{i}.example.net");}
    assert!(c.validate(&ak).is_ok());
    assert_eq!(c.resource_key(),"cloudfront:E123ABC");
    c.provider=Provider::HuaweiCdn;c.zone_id="0".into();assert!(c.validate(&ak).is_ok());
}

#[test]
fn group_threshold_respects_protected_members(){
    let yes=sample(100,true,false);let no=sample(100,false,true);let protected=sample(100,false,false);
    assert!(engine::aggregate_group(&[yes.clone(),no.clone()],1).ok);
    assert!(engine::aggregate_group(&[yes.clone(),no.clone()],2).eligible);
    assert!(!engine::aggregate_group(&[yes.clone(),protected.clone()],2).eligible);
    assert!(engine::aggregate_group(&[no.clone(),protected.clone()],2).eligible);
    let mut c=config();c.origin_mode=OriginMode::GroupSwitch;
    let mut groups=Vec::new();
    for i in 0..2{
        let mut g=c.origins[i].clone();g.id=id();g.target=format!("og-test-{i}");
        g.members=c.origins.iter().map(|o|{let mut o=o.clone();o.id=id();o.health_url="https://www.example.com/health".into();o}).collect();
        g.min_healthy=2;groups.push(g);
    }
    c.origins=groups;assert!(c.validate(&Credentials::default()).is_ok());
    c.origins[0].min_healthy=4;assert!(c.validate(&Credentials::default()).is_err());
}

#[test]
fn local_groups_validate_and_resolve_actual_members_for_every_provider(){
    for provider in [Provider::Edgeone,Provider::TencentCdn,Provider::AlibabaCdn,Provider::Esa,Provider::Cloudflare,Provider::Cloudfront,Provider::HuaweiCdn,Provider::Bunny]{
        let mut c=config();c.provider=provider;c.origin_mode=OriginMode::LocalGroup;c.record_id="42".into();
        match provider{Provider::Esa=>c.zone_id="12".into(),Provider::Cloudflare=>c.zone_id="a".repeat(32),Provider::Cloudfront=>c.zone_id="E123ABC".into(),Provider::HuaweiCdn=>c.zone_id="0".into(),_=>{}}
        let members=std::mem::take(&mut c.origins);
        c.origins=members.into_iter().enumerate().map(|(i,mut m)|{
            m.health_url="https://www.example.com/health".into();
            if provider==Provider::Cloudfront{m.target=format!("origin{i}.example.net");}
            let mut g=m.clone();g.id=id();g.target.clear();g.priority=Some(if i==0{2}else{1});g.members=vec![m];g.min_healthy=1;g
        }).collect();
        c.validate(&Credentials::default()).unwrap();
        assert_eq!(c.origins[0].priority,Some(1));
        assert_eq!(c.managed_origins().count(),3);
        for member in c.origins.iter().flat_map(|g|g.members.iter()){
            assert_eq!(c.by_target(&member.target).unwrap().id,member.id);
            assert_eq!(c.origin(&member.id).unwrap().target,member.target);
        }
        assert!(c.origin(&c.origins[0].id).is_none());
        let duplicate=c.origins[0].members[0].target.clone();
        c.origins[1].members[0].target=duplicate;
        assert!(c.validate(&Credentials::default()).is_err());
    }
}
#[test]
fn legacy_group_priorities_follow_original_order(){
    let mut c=config();c.origin_mode=OriginMode::GroupSwitch;
    c.origins=c.origins.into_iter().enumerate().map(|(i,mut member)|{
        member.health_url="https://www.example.com/health".into();
        let mut group=member.clone();group.id=id();group.target=format!("origin-test-{i}");
        group.members=vec![member];group.priority=None;group
    }).collect();
    let old=c.origins.iter().map(|g|g.id.clone()).collect::<Vec<_>>();
    let serialized=serde_json::to_string(&c).unwrap();
    let mut loaded:Config=serde_json::from_str(&serialized).unwrap();
    loaded.validate(&Credentials::default()).unwrap();
    assert_eq!(loaded.origins.iter().map(|g|g.priority.unwrap()).collect::<Vec<_>>(),vec![1,2,3]);
    assert_eq!(loaded.origins.iter().map(|g|g.id.clone()).collect::<Vec<_>>(),old);
}

#[tokio::test]
async fn sqlite_space_reclamation() {
    sqlx::any::install_default_drivers();
    for legacy in [false,true] {
        let dir=std::env::temp_dir().join(format!("originpilot-vacuum-{}",id()));
        std::fs::create_dir(&dir).unwrap();
        let path=dir.join("database.sqlite");
        let url=crate::db::sqlite_setup_url(&path).unwrap();
        let mut db=Db::connect("sqlite",&url).await.unwrap();
        let mode:i64=sqlx::query_scalar("PRAGMA auto_vacuum").fetch_one(&db.pool).await.unwrap();
        assert_eq!(mode,2);
        if legacy {
            let mut conn=db.pool.acquire().await.unwrap();
            sqlx::query("PRAGMA auto_vacuum=NONE").execute(&mut *conn).await.unwrap();
            sqlx::query("VACUUM").execute(&mut *conn).await.unwrap();
            drop(conn);
            db.pool.close().await;
            db=Db::connect("sqlite",&url).await.unwrap();
            let mode:i64=sqlx::query_scalar("PRAGMA auto_vacuum").fetch_one(&db.pool).await.unwrap();
            assert_eq!(mode,0);
        }
        let mut c=config();
        c.zone_id=format!("zone-{}",id());
        let s=Site{id:id(),config:c,runtime:Runtime::default(),has_credentials:false};
        db.create(&s,"").await.unwrap();
        let old=now()-31*86400;
        let mut rows:Vec<_>=(0..1300).map(|i| {
            let mut value=sample(old+i,true,false);
            value.detail="x".repeat(4096);
            ("expired".into(),value)
        }).collect();
        rows.push(("@public".into(),sample(now(),true,false)));
        let mut expired=Event::new(&s.id,"test","expired");
        expired.ts=old;
        db.commit(&s.id,&s.runtime,&rows,&[expired,Event::new(&s.id,"test","current")]).await.unwrap();
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").fetch_one(&db.pool).await.unwrap();
        let before=std::fs::metadata(&path).unwrap().len();
        db.prune().await.unwrap();
        let after=std::fs::metadata(&path).unwrap().len();
        assert!(after<before/2,"SQLite file size: {before} -> {after}");
        let mode:i64=sqlx::query_scalar("PRAGMA auto_vacuum").fetch_one(&db.pool).await.unwrap();
        let free:i64=sqlx::query_scalar("PRAGMA freelist_count").fetch_one(&db.pool).await.unwrap();
        assert_eq!((mode,free),(2,0));
        let report=db.report(&s.id,1).await.unwrap();
        assert_eq!(report.buckets.iter().map(|b|b.total).sum::<i64>(),1);
        assert_eq!(db.events(Some(&s.id),0,10).await.unwrap().len(),1);
        let integrity:String=sqlx::query_scalar("PRAGMA integrity_check").fetch_one(&db.pool).await.unwrap();
        assert_eq!(integrity,"ok");
        assert!(sqlx::query("PRAGMA foreign_key_check").fetch_all(&db.pool).await.unwrap().is_empty());
        db.pool.close().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn ordinary_users_only_check_public_addresses(){
    for s in ["127.0.0.1","10.0.0.1","169.254.169.254","::1","fc00::1","::ffff:192.168.1.1","2001:db8::1"]{
        assert!(!engine::public_probe_ip(s.parse().unwrap()),"{s}");
    }
    for s in ["8.8.8.8","2606:4700:4700::1111"]{assert!(engine::public_probe_ip(s.parse().unwrap()),"{s}");}
}
#[tokio::test]
async fn owned_sites_are_isolated(){
    sqlx::any::install_default_drivers();
    let db=crate::db::Db::connect("sqlite","sqlite::memory:").await.unwrap();
    let a=Site{id:id(),config:config(),runtime:Runtime::default(),has_credentials:false};
    let b=Site{id:id(),config:config(),runtime:Runtime::default(),has_credentials:false};
    db.create_owned(&a,"","alice").await.unwrap();
    db.create_owned(&b,"","bob").await.unwrap();
    assert_eq!(db.list_owned("alice").await.unwrap()[0].id,a.id);
    assert_eq!(db.list_owned("bob").await.unwrap()[0].id,b.id);
    assert!(db.get_owned(&a.id,"bob").await.unwrap().is_none());
    assert!(db.list_owned("admin").await.unwrap().is_empty());
    db.delete(&a.id).await.unwrap();
    assert_eq!(db.count_owned("alice").await.unwrap(),0);
    assert_eq!(db.count_owned("bob").await.unwrap(),1);
}

#[tokio::test]
async fn migrates_legacy_account_schema(){
    let dir=std::env::temp_dir().join(format!("originpilot-accounts-{}",id()));
    std::fs::create_dir(&dir).unwrap();
    let path=dir.join("installation.sqlite");
    let pool=crate::db::bootstrap(&path).await.unwrap();
    sqlx::query("DROP TABLE accounts").execute(&pool).await.unwrap();
    sqlx::query("CREATE TABLE accounts(username TEXT PRIMARY KEY,password_hash TEXT NOT NULL)").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO accounts(username,password_hash) VALUES('alice','legacy-hash')").execute(&pool).await.unwrap();
    pool.close().await;
    let pool=crate::db::bootstrap(&path).await.unwrap();
    let row:(String,i64)=sqlx::query_as("SELECT password_hash,enabled FROM accounts WHERE username='alice'").fetch_one(&pool).await.unwrap();
    assert_eq!(row,("legacy-hash".into(),1));
    sqlx::query("UPDATE accounts SET enabled=0 WHERE username='alice'").execute(&pool).await.unwrap();
    pool.close().await;
    let pool=crate::db::bootstrap(&path).await.unwrap();
    let enabled:i64=sqlx::query_scalar("SELECT enabled FROM accounts WHERE username='alice'").fetch_one(&pool).await.unwrap();
    assert_eq!(enabled,0);
    pool.close().await;std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ordinary_dns_provider_validation_and_identity(){
    let mut c=config();
    c.origins.iter_mut().for_each(|o|o.health_url="https://www.example.com/health".into());
    let token=Credentials{access_id:String::new(),secret_key:"fixture-token".into()};
    let ak=Credentials{access_id:"FIXTUREKEY".into(),secret_key:"fixture-secret".into()};
    let mut keys=std::collections::HashSet::new();
    for (provider,zone,record) in [
        (Provider::CloudflareDns,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        (Provider::Dnspod,"Example.COM.","00042"),
        (Provider::AlibabaDns,"example.com","123456"),
        (Provider::Route53,"/hostedzone/Z123","a")
    ]{
        let mut site=c.clone();site.provider=provider;site.zone_id=zone.into();site.record_id=record.into();site.mode=Mode::Automatic;
        site.public_target="old-cdn.example.net".into();site.origin_host="old.example.net".into();
        assert!(site.validate(if provider.token_auth(){&token}else{&ak}).is_ok(),"{provider:?}");
        assert!(keys.insert(site.resource_key()));
        assert!(site.public_target.is_empty()&&site.origin_host.is_empty());
        assert!(site.validate(&Credentials::default()).is_err());
        site.origins[0].target="2001:db8::1".into();
        assert!(site.validate(if provider.token_auth(){&token}else{&ak}).is_err());
    }
    assert_eq!(dns_relative_name("example.com","example.com").as_deref(),Some("@"));
    assert_eq!(dns_relative_name("a.b.example.com","example.com").as_deref(),Some("a.b"));
    assert!(dns_relative_name("badexample.com","example.com").is_none());
    let mut site=c.clone();site.provider=Provider::Route53;site.zone_id="Z123".into();site.record_id="AAAA".into();
    assert!(site.validate(&ak).is_err());
    for (i,o) in site.origins.iter_mut().enumerate(){o.target=format!("2001:db8::{:x}",i+1);}
    assert!(site.validate(&ak).is_ok());
    site.record_id="CNAME".into();site.dns_record_type="CNAME".into();
    for (i,o) in site.origins.iter_mut().enumerate(){o.target=format!("origin{i}.example.net");}
    assert!(site.validate(&ak).is_ok());
    site.origins[0].target=site.domain.clone();
    assert!(site.validate(&ak).is_err());
    c.provider=Provider::Cloudflare;c.zone_id="a".repeat(32);
    let key=c.resource_key();c.provider=Provider::CloudflareDns;c.record_id="b".repeat(32);
    assert_ne!(key,c.resource_key());
}

#[test]
fn explicit_record_type_and_provider_specific_ports(){
    let token=Credentials{access_id:String::new(),secret_key:"token".into()};
    let ak=Credentials{access_id:"FIXTURE".into(),secret_key:"fixture-secret".into()};
    for provider in [Provider::CloudflareDns,Provider::Dnspod,Provider::AlibabaDns,Provider::Route53]{
        for typ in ["A","AAAA","CNAME"]{
            let mut c=config();c.provider=provider;c.dns_record_type=typ.into();
            for o in &mut c.origins{o.health_url="https://www.example.com/health".into();}
            c.zone_id=match provider{Provider::CloudflareDns=>"a".repeat(32),Provider::Route53=>"Z123".into(),_=>"example.com".into()};
            c.record_id=match provider{Provider::CloudflareDns=>"b".repeat(32),Provider::Route53=>String::new(),_=>"42".into()};
            for(i,o)in c.origins.iter_mut().enumerate(){
                o.target=match typ{"A"=>format!("192.0.2.{}",i+1),"AAAA"=>format!("2001:db8::{}",i+1),_=>format!("origin{i}.example.net")};
            }
            assert!(c.validate(if provider.token_auth(){&token}else{&ak}).is_ok(),"{provider:?} {typ}");
            assert_eq!(c.dns_type(),Some(typ));
            c.dns_record_type=if typ=="A"{"AAAA"}else{"A"}.into();
            assert!(c.validate(if provider.token_auth(){&token}else{&ak}).is_err());
        }
    }
    let mut c=config();c.provider=Provider::TencentCdn;
    for(i,o)in c.origins.iter_mut().enumerate(){o.health_url="https://www.example.com/health".into();o.upstream_ports.port=Some(8080+i as u16);}
    assert!(c.validate(&ak).is_ok());
    c.origins[1].upstream_ports.port=None;assert!(c.validate(&ak).is_err());
    c.origins[1].upstream_ports.port=Some(0);assert!(c.validate(&ak).is_err());
    c.origins[1].upstream_ports.port=Some(8443);
    c.origins[1].target="backup.example.net".into();assert!(c.validate(&ak).is_err());
    c.provider=Provider::AlibabaCdn;assert!(c.validate(&ak).is_ok());
    c.provider=Provider::Edgeone;assert!(c.validate(&ak).is_err());
    for o in &mut c.origins{o.upstream_ports=UpstreamPorts{http_port:Some(8080),https_port:Some(8443),port:None};}
    assert!(c.validate(&ak).is_ok());
    c.provider=Provider::Cloudfront;c.zone_id="E123".into();
    for(i,o)in c.origins.iter_mut().enumerate(){o.target=format!("origin{i}.example.net");}
    assert!(c.validate(&ak).is_ok());c.origins[1].upstream_ports.http_port=Some(81);
    assert!(c.validate(&ak).is_err());
}

#[tokio::test]
async fn cloudflare_record_identity_migration_preserves_existing_site(){
    sqlx::any::install_default_drivers();
    let dir=std::env::temp_dir().join(format!("originpilot-migration-{}",id()));
    std::fs::create_dir_all(&dir).unwrap();
    let url=crate::db::sqlite_setup_url(&dir.join("db.sqlite")).unwrap();
    let db=Db::connect("sqlite",&url).await.unwrap();
    let mut c=config();c.provider=Provider::CloudflareDns;c.zone_id="a".repeat(32);c.record_id="b".repeat(32);
    let site=Site{id:id(),config:c.clone(),runtime:Runtime::default(),has_credentials:false};
    db.create(&site,"").await.unwrap();
    sqlx::query("UPDATE op_sites SET resource_key=$1 WHERE id=$2").bind(format!("cloudflare:{}:{}",c.zone_id,c.domain)).bind(&site.id).execute(&db.pool).await.unwrap();
    sqlx::query("UPDATE op_schema_version SET version=6 WHERE id=1").execute(&db.pool).await.unwrap();
    db.pool.close().await;
    let db=Db::connect("sqlite",&url).await.unwrap();
    let key:String=sqlx::query_scalar("SELECT resource_key FROM op_sites WHERE id=$1").bind(&site.id).fetch_one(&db.pool).await.unwrap();
    assert_eq!(key,c.resource_key());
    c.mode=Mode::Ddns;c.ddns=Some(crate::ddns::Settings{family:crate::ddns::Family::Ipv6,..Default::default()});c.origins.clear();c.record_id="c".repeat(32);
    let ipv6=Site{id:id(),config:c,runtime:Runtime::default(),has_credentials:false};
    db.create(&ipv6,"").await.unwrap();
    assert!(db.get(&site.id).await.unwrap().is_some());
    assert!(db.get(&ipv6.id).await.unwrap().is_some());
    db.pool.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}

// A replayed poll is not another independent observation or a reason to
// extend the continuous recovery window.
#[test]
fn replayed_or_out_of_order_samples_do_not_advance_streaks() {
    let c = config();
    let mut healthy = Health::default();
    healthy.observe(sample(100, true, false), &c);
    assert!(!healthy.observe(sample(100, true, false), &c));
    assert!(!healthy.observe(sample(99, false, true), &c));
    assert_eq!((healthy.successes, healthy.failures, healthy.good_since), (1, 0, 100));
    assert_eq!(healthy.last.as_ref().unwrap().ts, 100);
    assert!(!healthy.ready(&c, 100, false));
    healthy.observe(sample(105, true, false), &c);
    assert!(healthy.ready(&c, 105, false));
    assert!(!healthy.ready(&c, 105, true));
    assert!(healthy.ready(&c, 110, true));

    let mut failed = Health::default();
    failed.observe(sample(100, false, true), &c);
    assert!(!failed.observe(sample(100, false, true), &c));
    assert!(!failed.failed(&c, 100));
    failed.observe(sample(105, false, true), &c);
    assert!(failed.failed(&c, 105));
}

#[test]
fn future_samples_are_not_fresh_enough_to_switch() {
    let c = config();
    let mut r = Runtime { active: Some(c.origins[0].id.clone()), ..Runtime::default() };
    for t in [90, 95] { update(&mut r, &c, 0, t, false, true); }
    for t in [105, 110] { update(&mut r, &c, 1, t, true, false); }
    assert_eq!(decide(&c, &r, 100), Decision::NoHealthy);
    assert_eq!(decide(&c, &r, 110), Decision::Switch(c.origins[1].id.clone()));
    let mut failed = Health::default();
    for t in [105, 110] { failed.observe(sample(t, false, true), &c); }
    assert!(!failed.failed(&c, 100));
    assert!(failed.failed(&c, 110));
}


#[test]
fn ordinary_dns_allows_name_resolution_but_not_ambiguous_explicit_overwrite() {
    let mut c=config();
    c.mode=Mode::Automatic;
    c.provider=Provider::Dnspod;
    c.zone_id="Example.COM.".into();
    c.origins.iter_mut().for_each(|o|o.health_url="https://www.example.com/health".into());
    let creds=Credentials{access_id:"FIXTURE".into(),secret_key:"fixture".into()};
    c.validate(&creds).unwrap();
    assert!(c.record_id.is_empty());
    assert_eq!(c.dns_write_scope().as_deref(),Some("dnspod:example.com:www.example.com:A"));
    c.allow_overwrite=true;
    assert!(c.validate(&creds).is_err());
    c.record_id="42".into();
    assert!(c.validate(&creds).is_ok());
}

#[tokio::test]
async fn dns_scope_serializes_name_claim_and_preserves_distinct_explicit_ids() {
    sqlx::any::install_default_drivers();
    let db=Db::connect("sqlite","sqlite::memory:").await.unwrap();
    let mut cfg=config();
    cfg.mode=Mode::Automatic;
    cfg.provider=Provider::Dnspod;
    cfg.zone_id="example.com".into();
    cfg.dns_record_type="A".into();
    let site=|config:Config|Site{id:id(),config,runtime:Runtime::default(),has_credentials:true};
    let a=site(cfg.clone());
    let b=site(cfg.clone());
    let (a_result,b_result)=tokio::join!(db.create(&a,"fixture"),db.create(&b,"fixture"));
    assert_ne!(a_result.is_ok(),b_result.is_ok());
    let mut explicit=cfg.clone();
    explicit.allow_overwrite=true;
    explicit.record_id="42".into();
    assert!(db.create(&site(explicit.clone()),"fixture").await.is_err());
    let mut other=cfg.clone();
    other.domain="sub.example.com".into();
    other.allow_overwrite=true;
    other.record_id="42".into();
    let x=site(other.clone());
    db.create(&x,"fixture").await.unwrap();
    other.record_id="43".into();
    let y=site(other.clone());
    db.create(&y,"fixture").await.unwrap();
    assert!(db.ensure_dns_can_provision(&x.id,&x.config).await.is_err());
    assert!(db.ensure_dns_can_provision(&y.id,&y.config).await.is_err());
    other.record_id.clear();
    other.allow_overwrite=false;
    assert!(db.create(&site(other),"fixture").await.is_err());
    assert!(db.get(&x.id).await.unwrap().is_some()&&db.get(&y.id).await.unwrap().is_some());
    cfg.dns_record_type="AAAA".into();
    db.create(&site(cfg),"fixture").await.unwrap();
}
