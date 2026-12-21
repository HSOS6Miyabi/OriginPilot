//! Same benchmark source is compiled against the exact v9 baseline and v10
//! candidate. Test-only, explicit disposable CI service. No production workload.
use super::*;
use serde_json::json;
use std::sync::atomic::{AtomicUsize,Ordering};
const DAY:i64=86400;
const EPOCH:i64=1800057600;
const SITES:usize=8;
const WRITERS:usize=4;
const CYCLES:usize=192;
const ORIGINS:usize=6;
fn sid(i:usize)->String{format!("scalar-site-{i}")}
fn oid(j:usize)->String{if j==0{"@public".into()}else{format!("origin-{j}")}}
fn sample(i:usize,j:usize,t:i64)->Sample{
    let bad=(i as i64*13+j as i64*7+t/600)%67==0;
    Sample{ts:t,ok:!bad,eligible:bad&&(t/600+j as i64)%2==0,
        latency:20+(t/600+j as i64)%50,status_code:if bad{502}else{200},detail:"synthetic".into(),..Default::default()}
}
async fn storage(pool:&PgPool)->Vec<i64>{
    let r:(i64,i64,i64,i64)=sqlx::query_as("SELECT table_bytes,index_bytes,toast_bytes,total_bytes FROM hypertable_detailed_size('op_checks'::regclass)").fetch_one(pool).await.unwrap();
    vec![r.0,r.1,r.2,r.3]
}
type Counters=HashMap<String,Vec<i64>>;
async fn counters(pool:&PgPool)->(Counters,i64){
    let rows=sqlx::query("SELECT CASE WHEN upper(ltrim(query)) LIKE 'INSERT%' AND position('op_checks' in query)>0 THEN 'checks'
        WHEN upper(ltrim(query)) LIKE 'INSERT%' AND position('op_events' in query)>0 THEN 'events'
        WHEN upper(ltrim(query)) LIKE 'INSERT%' AND position('op_notification_outbox' in query)>0 THEN 'outbox'
        WHEN upper(ltrim(query)) LIKE 'UPDATE%' AND position('op_sites' in query)>0 THEN 'runtime' END AS k,
        SUM(calls)::bigint AS calls,SUM(wal_bytes)::bigint AS wal,SUM(shared_blks_hit)::bigint AS hit,SUM(shared_blks_read)::bigint AS read,
        SUM(shared_blks_dirtied)::bigint AS dirtied,SUM(shared_blks_written)::bigint AS written
        FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND toplevel GROUP BY k")
        .fetch_all(pool).await.unwrap();
    let values=rows.iter().filter_map(|r| r.get::<Option<String>,_>("k").map(|k|(k,["calls","wal","hit","read","dirtied","written"].iter().map(|c|r.get::<i64,_>(*c)).collect()))).collect();
    // Use a SQL difference from zero; no raw SQL text in receipt.
    let lsn:i64=sqlx::query_scalar("SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(),'0/0')::bigint").fetch_one(pool).await.unwrap();
    (values,lsn)
}
async fn digest(pool:&PgPool)->Vec<String>{
    let mut out=Vec::new();
    for q in [
        "SELECT md5(string_agg(ROW(site_id,origin_id,ts,ok::bigint,eligible::bigint,latency::bigint,status_code::bigint,detail)::text,E'\n' ORDER BY site_id,origin_id,ts)) FROM op_checks",
        "SELECT md5(string_agg(ROW(id,site_id,ts,kind,message,from_origin,to_origin,request_id)::text,E'\n' ORDER BY id)) FROM op_events",
        "SELECT md5(string_agg(ROW(event_id,kind,payload)::text,E'\n' ORDER BY event_id)) FROM op_notification_outbox",
        "SELECT md5(string_agg(ROW(id,runtime)::text,E'\n' ORDER BY id)) FROM op_sites",
    ] {out.push(sqlx::query_scalar(q).fetch_one(pool).await.unwrap());}
    out
}

#[tokio::test]
#[ignore = "explicit isolated report contract with configured feature mode"]
async fn scalar_product_report_stream_contract(){
    crate::features::init().unwrap();
    let expected=std::env::var("OP_SCALAR_PUBLIC_MONITOR").unwrap();
    assert_eq!(crate::features::enabled("public_monitor"),expected=="on");
    let db=Db::connect(&test_url().await).await.unwrap();
    let mut cfg=crate::tests::config();
    cfg.provider=crate::model::Provider::Standalone;
    cfg.mode=crate::model::Mode::Monitor;
    cfg.zone_id.clear();
    cfg.public_url=format!("https://{}/",cfg.domain);
    cfg.origins.truncate(1);
    cfg.origins[0].id="00000000-0000-4000-8000-000000000701".into();
    cfg.origins[0].target=cfg.domain.clone();
    cfg.origins[0].health_url=cfg.public_url.clone();
    cfg.validate(&crate::model::Credentials::default()).unwrap();
    let origin=cfg.origins[0].id.clone();
    let pure=Site{id:"scalar-pure".into(),config:cfg,runtime:Runtime::default(),has_credentials:false};
    let regular=Site{id:"scalar-regular".into(),config:crate::tests::config(),runtime:Runtime::default(),has_credentials:false};
    db.create(&pure,"").await.unwrap();db.create(&regular,"").await.unwrap();
    let since=1_800_000_000i64;
    for stream in [&origin[..],"@public"]{
        sqlx::query("INSERT INTO op_checks SELECT $1,$2,$3::bigint+j,0,1,10+j,502,'synthetic failure' FROM generate_series(-1,35) j")
            .bind(&pure.id).bind(stream).bind(since).execute(&db.pool).await.unwrap();
    }
    sqlx::query("INSERT INTO op_checks SELECT $1,'ordinary-origin',$2::bigint+j,0,1,10+j,502,'synthetic failure' FROM generate_series(-1,35) j")
        .bind(&regular.id).bind(since).execute(&db.pool).await.unwrap();
    let selected=if expected=="on"{"@public"}else{&origin};
    let mut encoded=Vec::new();
    for (id,stream,total) in [(&pure.id,selected,70),(&regular.id,"ordinary-origin",35)]{
        let r=db.report_between(id,since,since+35).await.unwrap();
        assert_eq!((r.since,r.until),(since,since+34));
        assert_eq!(r.buckets.iter().map(|b|b.total).sum::<i64>(),total);
        assert_eq!(r.failures.len(),30);
        for (i,f) in r.failures.iter().enumerate(){
            let offset=34-i as i64;
            assert_eq!((f.origin_id.as_str(),f.ts,f.latency,f.status_code,f.detail.as_str()),
                       (stream,since+offset,10+offset,502,"synthetic failure"));
        }
        encoded.push(serde_json::to_string(&r).unwrap());
    }
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM op_checks WHERE site_id=$1").bind(&pure.id).fetch_one(&db.pool).await.unwrap(),74);
    use sha2::{Digest,Sha256};
    println!("SCALAR_REPORT_CONTRACT {} {}",expected,hex::encode(Sha256::digest(serde_json::to_vec(&encoded).unwrap())));
}

#[tokio::test(flavor="multi_thread",worker_threads=6)]
#[ignore = "real, isolated baseline/candidate native timing only"]
async fn scalar_product_native_ab(){
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(),Ok("true"));
    assert_eq!(std::env::var("ORIGINPILOT_DISPOSABLE_CI").as_deref(),Ok("1"));
    let arm=std::env::var("OP_SCALAR_PRODUCT_ARM").unwrap();
    assert!(matches!(arm.as_str(),"base"|"narrow"));
    let url=test_url().await;
    let db=Db::connect(&url).await.unwrap();
    let actual:i64=sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(&db.pool).await.unwrap();
    assert_eq!(actual,if arm=="base"{9}else{10});
    sqlx::query("CREATE EXTENSION pg_stat_statements").execute(&db.pool).await.unwrap();
    assert_eq!(sqlx::query_scalar::<_,String>("SHOW autovacuum").fetch_one(&db.pool).await.unwrap(),"on");
    for i in 0..SITES {
        let mut cfg=crate::tests::config();
        cfg.zone_id=format!("zone-scalar-{i}");
        cfg.domain=format!("site-{i}.example.test");
        db.create(&Site{id:sid(i),config:cfg,runtime:Runtime::default(),has_credentials:false},"").await.unwrap();
    }
    sqlx::query("UPDATE op_notification_settings SET config=$1 WHERE id=1")
        .bind(json!({"enabled":true,"event_types":["cloud_observed"]}).to_string()).execute(&db.pool).await.unwrap();
    sqlx::raw_sql(&format!("WITH epochs(ts) AS (
        SELECT {EPOCH}-86400+i*120 FROM generate_series(0,719)i
        UNION ALL SELECT {EPOCH}-d*86400+k*900 FROM generate_series(2,7)d CROSS JOIN generate_series(0,95)k
        UNION ALL SELECT {EPOCH}-d*86400+k*21600 FROM generate_series(8,90)d CROSS JOIN generate_series(0,3)k),
        samples AS (SELECT ts,i,j,(i*13+j*7+ts/600)%67=0 AS bad FROM epochs
        CROSS JOIN generate_series(0,7)i CROSS JOIN generate_series(0,5)j)
        INSERT INTO op_checks SELECT 'scalar-site-'||i,CASE WHEN j=0 THEN '@public' ELSE 'origin-'||j END,ts,
        CASE WHEN bad THEN 0 ELSE 1 END,CASE WHEN bad AND (ts/600+j)%2=0 THEN 1 ELSE 0 END,
        20+(ts/600+j)%50,CASE WHEN bad THEN 502 ELSE 200 END,'synthetic' FROM samples ORDER BY ts,i,j"))
        .execute(&db.pool).await.unwrap();
    sqlx::raw_sql("VACUUM (ANALYZE) op_checks").execute(&db.pool).await.unwrap();
    let initial:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks").fetch_one(&db.pool).await.unwrap();
    assert_eq!(initial,78144);
    let initial_sizes=storage(&db.pool).await;
    let before=counters(&db.pool).await;
    let start=Arc::new(tokio::sync::Barrier::new(WRITERS+2));
    let chunks=Arc::new(tokio::sync::Barrier::new(WRITERS));
    let completed=Arc::new(AtomicUsize::new(0));
    let mut writers=tokio::task::JoinSet::new();
    for i in 0..WRITERS {
        let d=db.clone();let start=start.clone();let chunks=chunks.clone();let completed=completed.clone();
        writers.spawn(async move{
            let mut times=Vec::new();let mut cold=Vec::new();
            start.wait().await;
            for n in 0..CYCLES {
                if n==0||n==144{chunks.wait().await;}
                let t=EPOCH+n as i64*600;
                let samples=(0..ORIGINS).map(|j|(oid(j),sample(i,j,t))).collect::<Vec<_>>();
                let runtime=Runtime{last_cycle:t,status:"primary".into(),..Default::default()};
                let events=if n%8==0{vec![Event{id:format!("scalar-event-{i}-{n}"),site_id:sid(i),ts:t,kind:"cloud_observed".into(),message:"synthetic event".into(),from_origin:String::new(),to_origin:String::new(),request_id:String::new()}]}else{vec![]};
                let at=Instant::now();d.commit(&sid(i),&runtime,&samples,&events).await.unwrap();
                let ms=at.elapsed().as_secs_f64()*1000.;
                times.push(ms);if n==0||n==144{cold.push(ms);}
                completed.fetch_add(1,Ordering::SeqCst);
            }
            (times,cold)
        });
    }
    let mut readers=tokio::task::JoinSet::new();
    for mode in ["report","public"] {
        let d=db.clone();let start=start.clone();let completed=completed.clone();
        readers.spawn(async move{
            let mut times=Vec::new();let mut overlap=0;
            start.wait().await;
            for n in 0..64 {
                let at=Instant::now();
                let count=completed.load(Ordering::SeqCst);
                let until=EPOCH+((count/WRITERS).min(CYCLES) as i64)*600+1;
                if mode=="report" {
                    let r=d.report_between(&sid(n%SITES),until-DAY,until).await.unwrap();
                    assert!(r.buckets.iter().all(|b|b.total>=b.passed));
                }else{
                    let m=d.metrics_owned_since("admin",until-DAY).await.unwrap();
                    assert!(m.iter().all(|b|b.total>=b.passed));
                }
                times.push(at.elapsed().as_secs_f64()*1000.);
                if count<WRITERS*CYCLES&&completed.load(Ordering::SeqCst)>count{overlap+=1;}
            }
            assert!(overlap>0,"readers must overlap the ordinary concurrent writes");
            (mode,times,overlap)
        });
    }
    let mut write=Vec::new();let mut cold=Vec::new();
    while let Some(r)=writers.join_next().await{let (w,c)=r.unwrap();write.extend(w);cold.extend(c);}
    let mut read=HashMap::new();let mut overlap=HashMap::new();
    while let Some(r)=readers.join_next().await{let (name,t,o)=r.unwrap();read.insert(name,t);overlap.insert(name,o);}
    assert_eq!(write.len(),WRITERS*CYCLES);assert_eq!(cold.len(),WRITERS*2);
    let after=counters(&db.pool).await;
    let mut cost=HashMap::new();
    for (name,calls) in [("checks",WRITERS*CYCLES),("runtime",WRITERS*CYCLES),("events",WRITERS*CYCLES/8),("outbox",WRITERS*CYCLES/8)] {
        let a=after.0.get(name).unwrap();let empty=vec![0;6];let b=before.0.get(name).unwrap_or(&empty);
        let delta:Vec<_>=a.iter().zip(b).map(|(x,y)|x-y).collect();
        assert_eq!(delta[0],calls as i64,"{name}");assert!(delta.iter().all(|x|*x>=0));
        cost.insert(name,delta);
    }
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks").fetch_one(&db.pool).await.unwrap();
    let events:i64=sqlx::query_scalar("SELECT count(*) FROM op_events").fetch_one(&db.pool).await.unwrap();
    let outbox:i64=sqlx::query_scalar("SELECT count(*) FROM op_notification_outbox").fetch_one(&db.pool).await.unwrap();
    assert_eq!((count,events,outbox),(initial+(WRITERS*CYCLES*ORIGINS) as i64,(WRITERS*CYCLES/8) as i64,(WRITERS*CYCLES/8) as i64));
    let final_digest=digest(&db.pool).await;
    use sha2::{Digest,Sha256};
    let end=EPOCH+(CYCLES as i64-1)*600+1;
    let reports=serde_json::to_string(&db.report_between(&sid(0),end-DAY,end).await.unwrap()).unwrap();
    let mut metrics=db.metrics_owned_since("admin",end-DAY).await.unwrap();
    metrics.sort_by(|a,b|a.site_id.cmp(&b.site_id));
    let api_digest=hex::encode(Sha256::digest(serde_json::to_vec(&(reports,metrics)).unwrap()));
    // The ordinary duplicate key path must retain the original sample values.
    let mut duplicate=sample(0,0,EPOCH);duplicate.detail="must not replace".into();
    let runtime=Runtime{last_cycle:EPOCH+(CYCLES as i64-1)*600,status:"primary".into(),..Default::default()};
    db.commit(&sid(0),&runtime,&[(oid(0),duplicate)],&[]).await.unwrap();
    assert_eq!(digest(&db.pool).await,final_digest);
    println!("SCALAR_PRODUCT_RECEIPT {}",json!({"arm":arm,"version":actual,"counts":[count,events,outbox],"digest":final_digest,"api_digest":api_digest,
        "initial_sizes":initial_sizes,"final_sizes":storage(&db.pool).await,"write_ms":write,"cold_ms":cold,
        "read_ms":read,"overlap":overlap,"pgstat":cost,"instance_wal":after.1-before.1}));
}
