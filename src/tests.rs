use super::*;
use reqwest::header::{HeaderMap,HeaderValue};
use std::sync::atomic::{AtomicUsize,Ordering};
fn condition(kind:ConditionKind)->Condition{Condition{kind,name:"x-maintenance".into(),value:"true".into(),min:500,max:599,milliseconds:1000}}
pub(crate) fn config()->Config {Config {name:"test".into(),website:String::new(),domain:"www.example.com".into(),provider:Provider::Edgeone,mode:Mode::Simulation,ddns:None,allow_overwrite:false,origin_mode:OriginMode::Direct,origin_group_id:String::new(),enabled:true,zone_id:"zone-test".into(),record_id:String::new(),dns_record_type:String::new(),region:"cn-hangzhou".into(),origin_host:String::new(),representative:String::new(),public_url:String::new(),public_target:String::new(),interval:5,timeout:2,failure_count:2,recovery_count:2,recovery_seconds:10,dwell_seconds:10,retry_seconds:10,confirm_seconds:30,origins:(0..3).map(|i|Origin{id:id(),name:format!("P{}",i+1),target:format!("192.0.2.{}",i+1),upstream_ports:UpstreamPorts::default(),cloudfront_ip_address_type:None,health_url:"http://127.0.0.1:1/health".into(),members:vec![],min_healthy:1,priority:None,connect_mode:ConnectionMode::Direct,connect_ip:String::new(),host_header:String::new(),status_min:200,status_max:299,body_contains:String::new(),failure_conditions:vec![condition(ConditionKind::HttpStatusOrTransport),condition(ConditionKind::HeaderNotEqualsOrNoResponse)]}).collect()}}
fn sample(ts:i64,ok:bool,eligible:bool)->Sample{Sample{ts,ok,eligible,latency:12,status_code:if ok{200}else{503},detail:String::new(),conditions:vec![]}}
fn update(rt:&mut Runtime,cfg:&Config,i:usize,ts:i64,ok:bool,eligible:bool){rt.health.entry(cfg.origins[i].id.clone()).or_default().observe(sample(ts,ok,eligible),cfg);}
#[test]fn all_conditions_are_required(){let c=config();let o=&c.origins[0];let mut h=HeaderMap::new();h.insert("x-maintenance",HeaderValue::from_static("true"));let result=engine::evaluate(o,503,Some(&h),b"",false,false,false,20,"503".into());assert!(!result.ok&&!result.eligible);assert_eq!(result.conditions,vec![true,false]);let result=engine::evaluate(o,503,Some(&HeaderMap::new()),b"",false,false,false,20,"503".into());assert!(!result.ok&&result.eligible);let result=engine::evaluate(o,0,None,b"",false,false,true,20,"timeout".into());assert!(result.eligible);let result=engine::evaluate(o,200,Some(&HeaderMap::new()),b"",false,false,false,20,"200".into());assert!(result.ok&&!result.eligible);}
#[test]fn suppression_resets_failure_streak(){let c=config();let mut r=Runtime{active:Some(c.origins[0].id.clone()),..Default::default()};for t in [100,105]{update(&mut r,&c,1,t,true,false);update(&mut r,&c,2,t,true,false);}update(&mut r,&c,0,100,false,true);update(&mut r,&c,0,105,false,false);assert_eq!(r.health[&c.origins[0].id].status,HealthStatus::Suppressed);assert_eq!(r.health[&c.origins[0].id].failures,0);update(&mut r,&c,0,110,false,true);assert!(!matches!(decide(&c,&r,110),Decision::Switch(_)));update(&mut r,&c,0,115,false,true);assert_eq!(decide(&c,&r,115),Decision::Switch(c.origins[1].id.clone()));}
#[test]fn cascade_and_preferred_return(){let c=config();let mut r=Runtime{active:Some(c.origins[0].id.clone()),..Default::default()};for t in [100,105]{update(&mut r,&c,0,t,false,true);update(&mut r,&c,1,t,false,true);update(&mut r,&c,2,t,true,false);}assert_eq!(decide(&c,&r,105),Decision::Switch(c.origins[2].id.clone()));r.active=Some(c.origins[2].id.clone());r.last_switch=105;for t in [110,115,120]{update(&mut r,&c,1,t,true,false);update(&mut r,&c,2,t,true,false);}assert_eq!(decide(&c,&r,120),Decision::Switch(c.origins[1].id.clone()));r.active=Some(c.origins[1].id.clone());r.last_switch=120;for t in [125,130,135]{update(&mut r,&c,0,t,true,false);update(&mut r,&c,1,t,true,false);}assert_eq!(decide(&c,&r,135),Decision::Switch(c.origins[0].id.clone()));r.active=Some(c.origins[0].id.clone());assert_eq!(decide(&c,&r,135),Decision::Stay);}
#[test]fn refuses_unknown_and_all_down(){let c=config();let mut r=Runtime{active:Some(c.origins[0].id.clone()),..Default::default()};for t in [100,105]{for i in 0..3{update(&mut r,&c,i,t,false,true);}}assert_eq!(decide(&c,&r,105),Decision::NoHealthy);update(&mut r,&c,1,110,true,false);assert_eq!(decide(&c,&r,110),Decision::NoHealthy);r.pending=Some(Pending{from:c.origins[0].id.clone(),to:c.origins[1].id.clone(),since:110,request_id:"test".into()});assert_eq!(decide(&c,&r,110),Decision::Wait);}
#[tokio::test]async fn actual_http_checks(){let state=Arc::new(AtomicUsize::new(0));let route=axum::Router::new().route("/health",axum::routing::get({let state=state.clone();move||{let n=state.load(Ordering::SeqCst);async move{let mut h=HeaderMap::new();if n==1{h.insert("x-maintenance",HeaderValue::from_static("true"));}(if n==0{StatusCode::OK}else{StatusCode::SERVICE_UNAVAILABLE},h,"test")}}}));let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let addr=listener.local_addr().unwrap();let task=tokio::spawn(async move{axum::serve(listener,route).await.unwrap()});let mut c=config();c.origins[0].health_url=format!("http://unresolvable.invalid:{}/health", addr.port());c.origins[0].target=addr.ip().to_string();let p=engine::Prober::new().unwrap();assert!(p.check(&c.origins[0],2).await.ok);state.store(1,Ordering::SeqCst);let s=p.check(&c.origins[0],2).await;assert!(!s.ok&&!s.eligible);state.store(2,Ordering::SeqCst);let s=p.check(&c.origins[0],2).await;assert!(!s.ok&&s.eligible);task.abort();}
async fn db_contract(url:&str){
    let db=Db::connect(url).await.unwrap();
    assert!(db.schedules().await.unwrap().is_none());
    let schedule_db=db.clone();
    let listening=tokio::spawn(async move{schedule_db.listen_schedules().await});
    tokio::time::timeout(std::time::Duration::from_secs(5),async{
        while db.schedules().await.unwrap().is_none(){
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.expect("scheduler must LISTEN before publishing its snapshot");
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
    assert_eq!(db.schedules().await.unwrap().expect("listener is ready").iter().find(|s|s.id==u.id).unwrap().owner,account_a);
    db.reset_owned_runtime(&account_a).await.unwrap();
    let reset=db.get(&u.id).await.unwrap().unwrap().0.runtime;
    assert_eq!(reset.last_cycle,0);assert_eq!(reset.last_switch,u.runtime.last_switch);assert_eq!(reset.status,"paused");
    assert_eq!(db.delete_owned(&account_a).await.unwrap(),1);
    assert!(db.get(&u.id).await.unwrap().is_none());
    assert!(db.report(&u.id,1).await.unwrap().buckets.is_empty());
    assert!(db.report(&u.id,1).await.unwrap().events.is_empty());
    assert!(db.get(&v.id).await.unwrap().is_some());assert!(db.get(&s.id).await.unwrap().is_some());
    db.delete_owned(&account_b).await.unwrap();
    let schedule=db.schedules().await.unwrap().expect("listener is ready").into_iter().find(|row|row.id==s.id).unwrap();
    assert!(schedule.enabled&&!schedule.pending);
    assert_eq!(schedule.interval,s.config.interval);
    let t=now()-5;
    let samples=vec![("@public".into(),sample(t,true,false)),("@public".into(),sample(t+1,false,false)),("@public".into(),sample(t+2,false,true))];
    db.commit(&s.id,&s.runtime,&samples,&[Event::new(&s.id,"test","test")]).await.unwrap();
    let report=db.report(&s.id,1).await.unwrap();
    assert_eq!(report.buckets.iter().map(|b|b.total).sum::<i64>(),3);
    assert_eq!(report.buckets.iter().map(|b|b.passed).sum::<i64>(),1);
    assert_eq!(report.buckets.iter().map(|b|b.eligible).sum::<i64>(),1);
    // Explicit report buckets must use the requested width, not infer it
    // from the requested window. The existing test database is isolated.
    let fine=db.report_between_with_bucket(&s.id,t-60,t+3,Some(30)).await.unwrap();
    let wider=db.report_between_with_bucket(&s.id,t-120,t+3,Some(30)).await.unwrap();
    let coarse=db.report_between_with_bucket(&s.id,t-120,t+3,Some(60)).await.unwrap();
    assert_eq!((fine.bucket_seconds,wider.bucket_seconds,coarse.bucket_seconds),(30,30,60));
    assert_eq!((wider.since,wider.until),(coarse.since,coarse.until));
    for explicit in [&fine,&wider,&coarse]{
        assert_eq!(explicit.buckets.iter().map(|b|b.total).sum::<i64>(),3);
        assert_eq!(explicit.buckets.iter().map(|b|b.passed).sum::<i64>(),1);
        assert_eq!(explicit.buckets.iter().map(|b|b.eligible).sum::<i64>(),1);
        assert!(explicit.buckets.iter().all(|b|b.ts%explicit.bucket_seconds==0));
    }
    assert!(db.report_between_with_bucket(&s.id,t-86400,t+3,Some(30)).await.is_err());
    assert_eq!(db.events(Some(&s.id),t,10).await.unwrap().len(),1);
    assert!(db.get(&s.id).await.unwrap().is_some());

    s.config.enabled=false;
    s.runtime.last_cycle=t;
    s.runtime.last_cloud_attempt=t+1;
    s.runtime.pending=Some(Pending{from:"a".into(),to:"b".into(),since:t,request_id:"test".into()});
    db.update(&s,"").await.unwrap();
    let schedule=db.schedules().await.unwrap().expect("listener is ready").into_iter().find(|row|row.id==s.id).unwrap();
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
    assert!(worker.schedules().await.unwrap().expect("listener is ready").iter().any(|r|r.id==s.id&&r.pending));
    s.runtime.pending=None;
    s.runtime.last_cycle=t+2;
    worker.commit(&s.id,&s.runtime,&[],&[]).await.unwrap();
    let schedule=db.schedules().await.unwrap().expect("listener is ready").into_iter().find(|row|row.id==s.id).unwrap();
    assert!(!schedule.pending);
    assert_eq!(schedule.last_cycle,t+2);

    // A runtime/scheduler timestamp is not evidence that a new check was
    // actually committed. Inspect the same isolated fixture's stored rows.
    let committed:(i64,Option<i64>)=sqlx::query_as("SELECT COUNT(*), MAX(ts) FROM op_checks WHERE site_id=$1")
        .bind(&s.id).fetch_one(&db.pool).await.unwrap();
    assert_eq!(committed,(104,Some(t+2)));
    s.runtime.last_cycle=t+3;
    worker.commit(&s.id,&s.runtime,&[],&[]).await.unwrap();
    s.runtime.last_cycle=t+4;
    worker.commit(&s.id,&s.runtime,&rows,&[]).await.unwrap();
    let schedule=worker.schedules().await.unwrap().expect("listener is ready").into_iter().find(|row|row.id==s.id).unwrap();
    assert_eq!(schedule.last_cycle,t+4);
    let unchanged:(i64,Option<i64>)=sqlx::query_as("SELECT COUNT(*), MAX(ts) FROM op_checks WHERE site_id=$1")
        .bind(&s.id).fetch_one(&db.pool).await.unwrap();
    assert_eq!(unchanged,committed);
    let newer:i64=sqlx::query_scalar("SELECT COUNT(*) FROM op_checks WHERE site_id=$1 AND ts >= $2")
        .bind(&s.id).bind(t+3).fetch_one(&db.pool).await.unwrap();
    assert_eq!(newer,0);

    let old=now()-(db.retention().await.unwrap()+1)*86400;
    let expired_samples:Vec<_>=(0..1300).map(|i|("expired".into(),sample(old+i,true,false))).collect();
    let expired_events:Vec<_>=(0..1300).map(|i| {
        let mut event=Event::new(&s.id,"test","expired");
        event.ts=old+i;
        event
    }).collect();
    db.commit(&s.id,&s.runtime,&expired_samples,&expired_events).await.unwrap();
    db.prune().await.unwrap();
    let checks:i64=sqlx::query_scalar("SELECT COUNT(*) FROM op_checks WHERE site_id=$1").bind(&s.id).fetch_one(&db.pool).await.unwrap();
    let events:i64=sqlx::query_scalar("SELECT COUNT(*) FROM op_events WHERE site_id=$1").bind(&s.id).fetch_one(&db.pool).await.unwrap();
    assert_eq!((checks,events),(104,102));
    db.delete(&s.id).await.unwrap();
    assert!(db.get(&s.id).await.unwrap().is_none());
    assert!(worker.schedules().await.unwrap().expect("listener is ready").iter().all(|r|r.id!=s.id));
    listening.abort();
    let _=listening.await;
}
#[tokio::test]async fn postgres_contract(){let url=crate::db::test_url().await;db_contract(&url).await;}

// Isolated historical origin churn can outlast the current Config's origin cap.
#[tokio::test]
#[ignore = "disposable Timescale fixture; explicit 60001 synthetic row budget required"]
async fn report_explicit_historical_origin_row_limit(){
    assert_eq!(std::env::var("OP_TS_REPORT_ROW_LIMIT_FIXTURE").as_deref(),Ok("60001"));
    let db=crate::db::test_db().await;
    let mut c=config();
    c.zone_id=format!("zone-{}",id());
    let s=Site{id:id(),config:c,runtime:Runtime::default(),has_credentials:false};
    db.create(&s,"").await.unwrap();
    let end=(now()-60).div_euclid(30)*30;
    let from=end-599*30;
    let until=end+1;
    let inserted=sqlx::query("INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail)
        SELECT $1,'historic-'||origin::text,ts,1,0,12,200,'synthetic retired stream'
        FROM generate_series(1::bigint,100::bigint) AS g(origin)
        CROSS JOIN generate_series($2::bigint,$3::bigint,30::bigint) AS t(ts)")
        .bind(&s.id).bind(from).bind(end)
        .execute(&db.pool).await.unwrap().rows_affected();
    assert_eq!(inserted,60000);
    let complete=db.report_between_with_bucket(&s.id,from,until,Some(30)).await.unwrap();
    assert_eq!(complete.bucket_seconds,30);
    assert_eq!(complete.buckets.len(),60000);
    assert_eq!(complete.buckets.iter().map(|b|b.total).sum::<i64>(),60000);
    drop(complete);
    db.commit(&s.id,&s.runtime,&[("historic-extra".into(),sample(end,true,false))],&[]).await.unwrap();
    let error=db.report_between_with_bucket(&s.id,from,until,Some(30)).await.err().expect("must reject rather than truncate");
    assert_eq!(error.to_string(),"历史记录超过每站 60000 个采样结果，请手动缩短时段或调整粒度；不会自动降低粒度。");
    // The legacy default remains unbounded by the new explicit-only cap.
    let legacy=db.report_between(&s.id,from,until).await.unwrap();
    assert_eq!(legacy.buckets.iter().map(|b|b.total).sum::<i64>(),60001);
    // A legitimate coarser explicit width returns every original sample.
    let coarse=db.report_between_with_bucket(&s.id,from,until,Some(60)).await.unwrap();
    assert_eq!(coarse.bucket_seconds,60);
    assert_eq!(coarse.buckets.iter().map(|b|b.total).sum::<i64>(),60001);
}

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


#[test]
fn ordinary_users_only_check_public_addresses(){
    for s in ["127.0.0.1","10.0.0.1","169.254.169.254","::1","fc00::1","::ffff:192.168.1.1","2001:db8::1"]{
        assert!(!engine::public_probe_ip(s.parse().unwrap()),"{s}");
    }
    for s in ["8.8.8.8","2606:4700:4700::1111"]{assert!(engine::public_probe_ip(s.parse().unwrap()),"{s}");}
}
#[tokio::test]
async fn owned_sites_are_isolated(){
    let db=crate::db::test_db().await;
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
async fn postgres_account_scope_and_revocation() {
    let db=crate::db::test_db().await;
    let pool=&db.pool;
    sqlx::query("INSERT INTO op_auth_admin(id,password_hash) VALUES(1,'fixture-admin')").execute(pool).await.unwrap();
    sqlx::query("INSERT INTO op_auth_accounts(username,password_hash) VALUES('alice','fixture-a'),('bob','fixture-b')").execute(pool).await.unwrap();
    for (user,n) in [("alice",1u8),("bob",2),("admin",3)] {
        sqlx::query("INSERT INTO op_auth_sessions(token_digest,username,expires_at) VALUES($1,$2,$3)")
            .bind(vec![n;32]).bind(user).bind(now()+60).execute(pool).await.unwrap();
    }
    let mut issuing=pool.begin().await.unwrap();
    let _:String=sqlx::query_scalar("SELECT password_hash FROM op_auth_accounts WHERE username='alice' FOR UPDATE")
        .fetch_one(&mut *issuing).await.unwrap();
    let mut changer=pool.begin().await.unwrap();
    let pid:i32=sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *changer).await.unwrap();
    let change=tokio::spawn(async move {
        sqlx::query("UPDATE op_auth_accounts SET enabled=false WHERE username='alice'").execute(&mut *changer).await.unwrap();
        changer.commit().await.unwrap();
    });
    tokio::time::timeout(Duration::from_secs(5),async{
        loop{
            let waiting:bool=sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1))>0").bind(pid).fetch_one(pool).await.unwrap();
            if waiting{break}
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    sqlx::query("INSERT INTO op_auth_sessions(token_digest,username,expires_at) VALUES($1,'alice',$2)")
        .bind(vec![4u8;32]).bind(now()+60).execute(&mut *issuing).await.unwrap();
    issuing.commit().await.unwrap();
    change.await.unwrap();
    let sessions:Vec<String>=sqlx::query_scalar("SELECT username FROM op_auth_sessions ORDER BY username").fetch_all(pool).await.unwrap();
    assert_eq!(sessions,vec!["admin","bob"]);
    sqlx::query("UPDATE op_auth_admin SET password_hash='fixture-replaced' WHERE id=1").execute(pool).await.unwrap();
    let sessions:Vec<String>=sqlx::query_scalar("SELECT username FROM op_auth_sessions").fetch_all(pool).await.unwrap();
    assert_eq!(sessions,vec!["bob"]);
    db.pool.close().await;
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
    let url=crate::db::test_url().await;
    let db=Db::connect(&url).await.unwrap();
    let mut c=config();c.provider=Provider::CloudflareDns;c.zone_id="a".repeat(32);c.record_id="b".repeat(32);
    let site=Site{id:id(),config:c.clone(),runtime:Runtime::default(),has_credentials:false};
    // This isolated fixture constructs only the old v6 site/owner rows.
    // The current Db::create would also initialize v10 origin alert state,
    // which a genuine v6 site never had. Keep both new tables provably empty.
    let database:String=sqlx::query_scalar("SELECT current_database()").fetch_one(&db.pool).await.unwrap();
    assert!(database.starts_with("op_test_"));
    let mut legacy=db.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO op_sites(id,resource_key,config,secret,runtime,updated_at) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(&site.id).bind(format!("cloudflare:{}:{}",c.zone_id,c.domain)).bind(serde_json::to_string(&site.config).unwrap()).bind("").bind(serde_json::to_string(&site.runtime).unwrap()).bind(crate::model::now()).execute(&mut *legacy).await.unwrap();
    sqlx::query("INSERT INTO op_site_owners(site_id,username) VALUES($1,'admin')").bind(&site.id).execute(&mut *legacy).await.unwrap();
    let old_row:String=sqlx::query_scalar("SELECT ROW(s.id,s.config,s.secret,s.runtime,s.updated_at,o.username)::text FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id WHERE s.id=$1").bind(&site.id).fetch_one(&mut *legacy).await.unwrap();
    let empty:i64=sqlx::query_scalar("SELECT count(*) FROM op_origin_alert_state").fetch_one(&mut *legacy).await.unwrap();
    assert_eq!(empty,0);
    let evidence_empty:i64=sqlx::query_scalar("SELECT count(*) FROM op_origin_alert_evidence").fetch_one(&mut *legacy).await.unwrap();
    assert_eq!(evidence_empty,0);
    sqlx::query("DROP TABLE op_origin_alert_evidence").execute(&mut *legacy).await.unwrap();
    sqlx::query("DROP TABLE op_origin_alert_state").execute(&mut *legacy).await.unwrap();
    sqlx::query("UPDATE op_schema_version SET version=6 WHERE id=1").execute(&mut *legacy).await.unwrap();
    legacy.commit().await.unwrap();
    db.pool.close().await;
    let db=Db::connect(&url).await.unwrap();
    let key:String=sqlx::query_scalar("SELECT resource_key FROM op_sites WHERE id=$1").bind(&site.id).fetch_one(&db.pool).await.unwrap();
    assert_eq!(key,c.resource_key());
    assert_eq!(old_row,sqlx::query_scalar::<_,String>("SELECT ROW(s.id,s.config,s.secret,s.runtime,s.updated_at,o.username)::text FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id WHERE s.id=$1").bind(&site.id).fetch_one(&db.pool).await.unwrap());
    c.mode=Mode::Ddns;c.ddns=Some(crate::ddns::Settings{family:crate::ddns::Family::Ipv6,..Default::default()});c.origins.clear();c.record_id="c".repeat(32);
    let ipv6=Site{id:id(),config:c,runtime:Runtime::default(),has_credentials:false};
    db.create(&ipv6,"").await.unwrap();
    assert!(db.get(&site.id).await.unwrap().is_some());
    assert!(db.get(&ipv6.id).await.unwrap().is_some());
    db.pool.close().await;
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
    let db=crate::db::test_db().await;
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

#[tokio::test]
async fn legacy_unknown_provider_isolated_without_rebinding_or_losing_history(){
    let db=crate::db::test_db().await;
    let now=now();
    sqlx::query("INSERT INTO op_auth_accounts(username,password_hash) VALUES('alice','synthetic-a'),('bob','synthetic-b')").execute(&db.pool).await.unwrap();
    let a=Site{id:id(),config:config(),runtime:Runtime{last_cycle:now,..Default::default()},has_credentials:false};
    let mut other=config();other.zone_id="zone-other".into();
    let a2=Site{id:id(),config:other,runtime:Runtime::default(),has_credentials:false};
    let b=Site{id:id(),config:config(),runtime:Runtime::default(),has_credentials:false};
    db.create_owned(&a,"","alice").await.unwrap();
    db.create_owned(&a2,"","alice").await.unwrap();
    db.create_owned(&b,"","bob").await.unwrap();
    let mut unknown_ids=Vec::new();
    for (i,mode) in ["monitor","automatic"].into_iter().enumerate(){
        let id=id();
        let mut old=serde_json::to_value(config()).unwrap();
        old["provider"]=serde_json::json!(if i==0{"future-legacy"}else{"standalone"});
        old["mode"]=serde_json::json!(mode);
        old["name"]=serde_json::json!(format!("Legacy fixture {i}"));
        old["historical_unknown_field"]=serde_json::json!("keep exactly");
        let raw=serde_json::to_string_pretty(&old).unwrap();
        let runtime=serde_json::to_string(&Runtime{last_cycle:now-30,status:"legacy_unknown".into(),..Default::default()}).unwrap();
        sqlx::query("INSERT INTO op_sites(id,resource_key,config,secret,runtime,updated_at) VALUES($1,$2,$3,$4,$5,$6)")
            .bind(&id).bind(format!("standalone:fixture-{i}")).bind(raw).bind(if i==1{"synthetic-envelope-not-a-real-secret"}else{""}).bind(runtime).bind(now-100)
            .execute(&db.pool).await.unwrap();
        sqlx::query("INSERT INTO op_site_owners VALUES($1,'alice')").bind(&id).execute(&db.pool).await.unwrap();
        sqlx::query("INSERT INTO op_checks VALUES($1,'@public',$2,1,0,19,200,'historic literal')").bind(&id).bind(now-20).execute(&db.pool).await.unwrap();
        sqlx::query("INSERT INTO op_events VALUES($1,$2,$3,'legacy_event','historic literal','','','')").bind(format!("legacy-event-{i}")).bind(&id).bind(now-20).execute(&db.pool).await.unwrap();
        unknown_ids.push(id);
    }
    let preserved:Vec<String>=sqlx::query_scalar("SELECT ROW(s.id,s.config,s.secret,s.runtime,s.resource_key,s.updated_at,o.username)::text FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id WHERE s.resource_key LIKE 'standalone:fixture-%' ORDER BY s.id").fetch_all(&db.pool).await.unwrap();
    let a_inventory=db.inventory_owned("alice").await.unwrap();
    assert_eq!(a_inventory.sites.len(),2);
    assert_eq!(a_inventory.unavailable.len(),2);
    assert!(a_inventory.unavailable.iter().all(|s|unknown_ids.contains(&s.id)&&matches!((s.provider.as_deref(),s.reason),(Some("future-legacy"),"unknown_provider")|(Some("standalone"),"invalid_config"))));
    let json=serde_json::to_string(&a_inventory.unavailable).unwrap();
    assert!(!json.contains("synthetic-envelope")&&!json.contains("historical_unknown_field")&&!json.contains("legacy_unknown"));
    let other=db.inventory_owned("bob").await.unwrap();
    assert_eq!(other.sites.len(),1);assert_eq!(other.sites[0].id,b.id);assert!(other.unavailable.is_empty());
    let admin=db.inventory_owned("admin").await.unwrap();assert!(admin.sites.is_empty()&&admin.unavailable.is_empty());
    assert_eq!(db.count_owned("alice").await.unwrap(),4);
    for id in &unknown_ids {
        assert!(db.get_owned(id,"alice").await.is_err());
        assert!(db.get_owned(id,"bob").await.unwrap().is_none());
        let r=db.report_between(id,now-60,now+1).await.unwrap();
        assert_eq!(r.buckets.iter().map(|x|x.total).sum::<i64>(),1);
        assert_eq!(r.events[0].message,"historic literal");
    }
    assert_eq!(db.metrics_owned_since("alice",now-60).await.unwrap().len(),2);
    assert_eq!(db.events_owned("alice",now-60,20).await.unwrap().len(),2);
    assert!(db.events_owned("bob",now-60,20).await.unwrap().is_empty());

    let listener_db=db.clone();
    let listener=tokio::spawn(async move{listener_db.listen_schedules().await});
    let schedules=tokio::time::timeout(std::time::Duration::from_secs(5),async{
        loop{if let Some(s)=db.schedules().await.unwrap(){break s}tokio::time::sleep(std::time::Duration::from_millis(20)).await;}
    }).await.unwrap();
    assert_eq!(schedules.len(),3);
    assert!(schedules.iter().all(|s|!unknown_ids.contains(&s.id)));
    assert!(schedules.iter().any(|s|s.id==a.id&&s.owner=="alice"&&s.owner_enabled));
    // Usual startup/runtime-reset and account reset must progress on valid
    // records without changing the unknown originals or their ownership.
    db.reset_runtime().await.unwrap();
    db.reset_owned_runtime("alice").await.unwrap();
    assert_eq!(db.get_owned(&a.id,"alice").await.unwrap().unwrap().0.runtime.last_cycle,0);
    let sample=Sample{ts:now,ok:true,status_code:200,latency:12,detail:"normal business sample".into(),..Default::default()};
    db.commit(&a.id,&Runtime{last_cycle:now,..Default::default()},&[("@public".into(),sample)],&[]).await.unwrap();
    assert_eq!(db.get_owned(&a.id,"alice").await.unwrap().unwrap().0.runtime.last_cycle,now);
    let mut dns=config();dns.provider=Provider::CloudflareDns;dns.mode=Mode::Automatic;dns.zone_id="a".repeat(32);dns.dns_record_type="A".into();
    assert!(dns.dns_write_scope().is_some());
    assert!(db.ensure_dns_can_provision(&a.id,&dns).await.is_err(),"an unreadable prior configuration must not relax DNS ownership proof");
    assert_eq!(preserved,sqlx::query_scalar::<_,String>("SELECT ROW(s.id,s.config,s.secret,s.runtime,s.resource_key,s.updated_at,o.username)::text FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id WHERE s.resource_key LIKE 'standalone:fixture-%' ORDER BY s.id").fetch_all(&db.pool).await.unwrap());
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT COUNT(*) FROM op_checks c JOIN op_sites s ON s.id=c.site_id WHERE s.resource_key LIKE 'standalone:fixture-%'").fetch_one(&db.pool).await.unwrap(),2);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT COUNT(*) FROM op_events e JOIN op_sites s ON s.id=e.site_id WHERE s.resource_key LIKE 'standalone:fixture-%'").fetch_one(&db.pool).await.unwrap(),2);
    listener.abort();
}


#[tokio::test]
async fn revo_standalone_persisted_homepage_and_incident_lifecycle(){
    let db=crate::db::test_db().await;
    let mut cfg=config();cfg.provider=Provider::Standalone;cfg.mode=Mode::Monitor;cfg.zone_id.clear();
    cfg.public_url=format!("https://{}/",cfg.domain);cfg.origins.truncate(1);
    cfg.origins[0].target=cfg.domain.clone();cfg.origins[0].health_url=cfg.public_url.clone();
    cfg.failure_count=2;cfg.recovery_count=2;
    cfg.validate(&Credentials::default()).unwrap();
    let mut wrong=cfg.clone();wrong.origins[0].cloudfront_ip_address_type=Some(CloudfrontIpAddressType::Ipv6);
    assert!(!wrong.standalone_shape());assert!(wrong.validate(&Credentials::default()).is_err());
    let site_id=id();
    let initial=now()-30;
    let mut runtime=Runtime::default();runtime.public=Some(sample(initial,false,true));
    let seed=Site{id:site_id.clone(),config:cfg.clone(),runtime:runtime.clone(),has_credentials:false};
    db.create(&seed,"").await.unwrap();
    // Only a disposable synthetic legacy row. No live endpoint or secret.
    let mut legacy=serde_json::to_value(&runtime).unwrap();
    for field in ["public_health","public_incident","last_public_failure"]{legacy.as_object_mut().unwrap().remove(field);}
    let mut original=serde_json::to_value(&cfg).unwrap();
    original["legacy_extension"]=serde_json::json!({"keep":true});
    let raw_config=serde_json::to_string_pretty(&original).unwrap();
    let opaque="synthetic-not-a-real-envelope";
    sqlx::query("UPDATE op_sites SET config=$1,secret=$2,runtime=$3 WHERE id=$4").bind(&raw_config).bind(opaque).bind(serde_json::to_string(&legacy).unwrap()).bind(&site_id).execute(&db.pool).await.unwrap();
    let db_before:(String,String,String)=sqlx::query_as("SELECT config,secret,resource_key FROM op_sites WHERE id=$1").bind(&site_id).fetch_one(&db.pool).await.unwrap();
    let (s,projected)=db.get_owned(&site_id,"admin").await.unwrap().unwrap();
    assert!(projected.is_empty()&&!s.has_credentials&&s.runtime.public_incident);
    assert!(s.runtime.public_health.last.is_none(),"legacy incident latch must not invent prior consecutive samples");
    assert_eq!(s.runtime.last_public_failure.as_ref().unwrap().ts,initial);
    assert!(db.inventory_owned("admin").await.unwrap().sites.iter().any(|s|s.id==site_id));
    db.reset_runtime().await.unwrap();
    let (mut s,empty)=db.get(&site_id).await.unwrap().unwrap();
    assert!(empty.is_empty()&&s.runtime.public_incident&&s.runtime.health.is_empty());
    assert_eq!(s.runtime.last_public_failure.as_ref().unwrap().ts,initial);
    assert!(s.runtime.observe_public(&sample(initial+1,true,false),&cfg).is_none());
    assert!(s.runtime.observe_public(&sample(initial+1,true,false),&cfg).is_none());
    let kind=s.runtime.observe_public(&sample(initial+2,true,false),&cfg).unwrap();assert_eq!(kind,"public_up");
    let event=Event::new(&site_id,kind,"synthetic recovery");
    db.commit(&site_id,&s.runtime,&[("@public".into(),sample(initial+2,true,false))],&[event]).await.unwrap();
    db.reset_runtime().await.unwrap();
    let (mut after,_)=db.get(&site_id).await.unwrap().unwrap();
    assert!(!after.runtime.public_incident);
    assert_eq!(after.runtime.last_public_failure.as_ref().unwrap().ts,initial);
    assert!(after.runtime.observe_public(&sample(initial+3,true,false),&cfg).is_none());
    assert_eq!(db.report_between(&site_id,initial-1,now()+1).await.unwrap().events.iter().filter(|e|e.kind=="public_up").count(),1);
    let db_after:(String,String,String)=sqlx::query_as("SELECT config,secret,resource_key FROM op_sites WHERE id=$1").bind(&site_id).fetch_one(&db.pool).await.unwrap();
    assert_eq!(db_before,db_after);
    assert!(db.update_standalone(&after).await.is_err(),"typed edit must not erase unknown extensions");
    after.config.enabled=false;after.runtime.status="paused".into();
    db.toggle_standalone(&after).await.unwrap();
    let (mut reenabled,_)=db.get(&site_id).await.unwrap().unwrap();
    reenabled.config.enabled=true;reenabled.runtime.reset_observations();
    db.toggle_standalone(&reenabled).await.unwrap();
    let (changed,secret,key):(String,String,String)=sqlx::query_as("SELECT config,secret,resource_key FROM op_sites WHERE id=$1").bind(&site_id).fetch_one(&db.pool).await.unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&changed).unwrap(),original);
    assert_eq!(secret,opaque);assert_eq!(key,db_before.2);
    let (final_site,_)=db.get(&site_id).await.unwrap().unwrap();
    assert!(!final_site.runtime.public_incident&&final_site.runtime.last_public_failure.is_none());
}

#[tokio::test]
async fn revo_standalone_probe_one_physical_loopback_sample(){
    // The persisted strict HTTPS-homepage shape has its own model/DB tests.
    // This fixture tests only one physical prober invocation, on a local HTTP
    // listener with synthetic values, not a real domain or external TLS route.
    let calls=Arc::new(AtomicUsize::new(0));
    let route=axum::Router::new().route("/",axum::routing::get({let calls=calls.clone();move||{
        calls.fetch_add(1,Ordering::SeqCst);async{StatusCode::OK}
    }}));
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr=listener.local_addr().unwrap();
    let task=tokio::spawn(async move{axum::serve(listener,route).await.unwrap()});
    let mut c=config();c.provider=Provider::Standalone;c.mode=Mode::Monitor;c.zone_id.clear();
    c.origins.truncate(1);c.origins[0].target=c.domain.clone();
    c.public_url=format!("https://{}/",c.domain);c.origins[0].health_url=c.public_url.clone();
    c.validate(&Credentials::default()).unwrap();
    let mut synthetic=c.clone();
    synthetic.origins[0].target=addr.ip().to_string();
    synthetic.origins[0].health_url=format!("http://{addr}/");
    synthetic.public_url=synthetic.origins[0].health_url.clone();
    let prober=engine::Prober::new().unwrap();
    let rows=prober.check_site(&synthetic).await;
    assert_eq!(calls.load(Ordering::SeqCst),1);
    assert!(rows[0].1.ok);
    if crate::features::enabled("public_monitor"){
        assert_eq!(rows.len(),2);assert_eq!(rows[1].0.id,"@public");
        assert_eq!(serde_json::to_value(&rows[0].1).unwrap(),serde_json::to_value(&rows[1].1).unwrap());
    }else{assert_eq!(rows.len(),1);}
    task.abort();
}


#[tokio::test]
async fn standalone_failure_history_limits_unique_stream_before_limit(){
    let db=crate::db::test_db().await;
    let mut cfg=config();cfg.provider=Provider::Standalone;cfg.mode=Mode::Monitor;cfg.zone_id.clear();
    cfg.public_url=format!("https://{}/",cfg.domain);cfg.origins.truncate(1);
    cfg.origins[0].target=cfg.domain.clone();cfg.origins[0].health_url=cfg.public_url.clone();
    cfg.validate(&Credentials::default()).unwrap();
    let origin=cfg.origins[0].id.clone();
    let pure=Site{id:id(),config:cfg,runtime:Runtime::default(),has_credentials:false};
    let regular=Site{id:id(),config:config(),runtime:Runtime::default(),has_credentials:false};
    db.create(&pure,"").await.unwrap();db.create(&regular,"").await.unwrap();
    let since=1_700_000_000i64;
    // Deliberately represent 35 physical observations with both display
    // streams, plus two out-of-window failures and one additional out-of-window success.
    for stream in [&origin[..],"@public"]{
        sqlx::query("INSERT INTO op_checks SELECT $1,$2,$3::bigint+j,0,1,10,502,'synthetic failure' FROM generate_series(-1,35) j")
            .bind(&pure.id).bind(stream).bind(since).execute(&db.pool).await.unwrap();
    }
    sqlx::query("INSERT INTO op_checks VALUES($1,$2,$3,1,0,5,200,'synthetic good')")
        .bind(&pure.id).bind(&origin).bind(since+40).execute(&db.pool).await.unwrap();
    sqlx::query("INSERT INTO op_checks SELECT $1,'ordinary-origin',$2::bigint+j,0,1,10,502,'synthetic failure' FROM generate_series(-1,35) j")
        .bind(&regular.id).bind(since).execute(&db.pool).await.unwrap();
    let selected=if crate::features::enabled("public_monitor"){"@public"}else{&origin};
    for (id,stream) in [(&pure.id,selected),(&regular.id,"ordinary-origin")]{
        let result=db.report_between(id,since,since+35).await.unwrap();
        assert_eq!(result.failures.len(),30);
        assert!(result.failures.iter().all(|s|s.origin_id==stream));
        assert_eq!(result.failures.first().unwrap().ts,since+34);
        assert_eq!(result.failures.last().unwrap().ts,since+5);
    }
    let retained:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks WHERE site_id=$1")
        .bind(&pure.id).fetch_one(&db.pool).await.unwrap();
    assert_eq!(retained,75,"do not rewrite or delete the original display mirrors or out-of-window history");
}

#[test]
fn cloudfront_origin_ip_protocol_is_optional_typed_and_provider_scoped(){
    let mut c=config();
    let old=serde_json::to_value(&c.origins[0]).unwrap();
    assert!(old.get("cloudfront_ip_address_type").is_none());
    let decoded:Origin=serde_json::from_value(old.clone()).unwrap();
    assert!(decoded.cloudfront_ip_address_type.is_none());
    let mut invalid=old;
    invalid["cloudfront_ip_address_type"]=serde_json::json!("unknown");
    assert!(serde_json::from_value::<Origin>(invalid).is_err());
    for (i,o) in c.origins.iter_mut().enumerate(){
        o.target=format!("origin{i}.example.net");
        o.health_url=format!("https://origin{i}.example.net/health");
    }
    c.validate(&Credentials::default()).unwrap();
    c.origins[0].cloudfront_ip_address_type=Some(CloudfrontIpAddressType::Ipv6);
    assert!(c.validate(&Credentials::default()).unwrap_err().to_string().contains("CloudFront"));
    c.provider=Provider::Cloudfront;c.zone_id="E123ABC".into();
    c.origins[1].cloudfront_ip_address_type=Some(CloudfrontIpAddressType::Ipv4);
    c.origins[2].cloudfront_ip_address_type=Some(CloudfrontIpAddressType::Dualstack);
    c.validate(&Credentials::default()).unwrap();
    let serialized=serde_json::to_value(&c).unwrap();
    assert_eq!(serialized["origins"][0]["cloudfront_ip_address_type"],"ipv6");
    assert_eq!(serialized["origins"][1]["cloudfront_ip_address_type"],"ipv4");
    assert_eq!(serialized["origins"][2]["cloudfront_ip_address_type"],"dualstack");
    c.origin_mode=OriginMode::LocalGroup;
    c.origins=std::mem::take(&mut c.origins).into_iter().map(|m|{
        let mut g=m.clone();g.id=id();g.target.clear();g.cloudfront_ip_address_type=None;g.members=vec![m];g
    }).collect();
    c.validate(&Credentials::default()).unwrap();
    assert!(c.managed_origins().all(|o|o.cloudfront_ip_address_type.is_some()));
    c.origins[0].cloudfront_ip_address_type=Some(CloudfrontIpAddressType::Ipv6);
    assert!(c.validate(&Credentials::default()).is_err());
}
