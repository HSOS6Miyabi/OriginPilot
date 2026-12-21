use super::*;

async fn legacy_v9(pool:&PgPool) {
    for source in [include_str!("schema.sql"),include_str!("migrations/002_report_index.sql"),
        include_str!("migrations/003_notifications.sql"),include_str!("migrations/004_public_metrics_index.sql"),
        include_str!("migrations/005_public_metrics_covering_index.sql"),include_str!("migrations/006_site_owners.sql")] {
        sqlx::raw_sql(source).execute(pool).await.unwrap();
    }
    sqlx::query("SELECT create_hypertable('public.op_checks'::regclass,by_range('ts',86400::bigint),create_default_indexes=>FALSE)::text").execute(pool).await.unwrap();
    for source in [include_str!("migrations/008_auth_pg.sql"),include_str!("migrations/009_dashboard_updates.sql")] {
        for statement in source.split("-- op:statement").map(str::trim).filter(|s|!s.is_empty()) {
            sqlx::query(statement).execute(pool).await.unwrap();
        }
    }
    sqlx::raw_sql("CREATE TABLE op_schema_version(id BIGINT PRIMARY KEY CHECK(id=1),version BIGINT NOT NULL);
        INSERT INTO op_schema_version VALUES(1,9);
        INSERT INTO op_sites VALUES('scalar-fixture','scalar-fixture','{}','','{}',0);
        INSERT INTO op_site_owners VALUES('scalar-fixture','admin');
        INSERT INTO op_checks VALUES
        ('scalar-fixture','@public',10,1,1,2147483647,0,'raw unknown old detail'),
        ('scalar-fixture','@public',86410,0,1,25,599,'HTTP 599'),
        ('scalar-fixture','origin',172810,0,0,0,999,'raw boundary');").execute(pool).await.unwrap();
}

type Check=(String,String,i64,i64,i64,i64,i64,String);
async fn checks(pool:&PgPool)->Vec<Check>{
    sqlx::query_as("SELECT site_id,origin_id,ts,ok::bigint,eligible::bigint,latency::bigint,status_code::bigint,detail FROM op_checks ORDER BY site_id,origin_id,ts").fetch_all(pool).await.unwrap()
}
async fn metadata(pool:&PgPool)->(Vec<(String,String,i64,i64)>,Vec<(String,String)>,Vec<String>,Vec<(String,String,String)>){
    let chunks=sqlx::query_as("SELECT chunk_schema,chunk_name,range_start_integer,range_end_integer FROM timescaledb_information.chunks WHERE hypertable_schema='public' AND hypertable_name='op_checks' ORDER BY chunk_schema,chunk_name").fetch_all(pool).await.unwrap();
    let indexes=sqlx::query_as("SELECT indexname,indexdef FROM pg_indexes WHERE schemaname='public' AND tablename='op_checks' ORDER BY indexname").fetch_all(pool).await.unwrap();
    let triggers=sqlx::query_scalar("SELECT (c.relname||':'||t.tgname)::text FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE NOT t.tgisinternal AND n.nspname='public' ORDER BY c.relname,t.tgname").fetch_all(pool).await.unwrap();
    let chunk_indexes=sqlx::query_as("SELECT (i.schemaname||'.'||i.tablename)::text,i.indexname,i.indexdef FROM pg_indexes i JOIN timescaledb_information.chunks c ON i.schemaname=c.chunk_schema AND i.tablename=c.chunk_name WHERE c.hypertable_schema='public' AND c.hypertable_name='op_checks' ORDER BY i.schemaname,i.tablename,i.indexname").fetch_all(pool).await.unwrap();
    (chunks,indexes,triggers,chunk_indexes)
}
async fn version(pool:&PgPool)->i64{
    sqlx::query_scalar("SELECT version FROM op_schema_version WHERE id=1").fetch_one(pool).await.unwrap()
}
async fn types(pool:&PgPool)->Vec<String>{
    sqlx::query_scalar("SELECT data_type::text FROM information_schema.columns WHERE table_schema='public' AND table_name='op_checks' AND column_name IN ('ok','eligible','latency','status_code') ORDER BY ordinal_position").fetch_all(pool).await.unwrap()
}

#[tokio::test]
async fn scalar_migration_rejects_invalid_history_and_preserves_chunks_rows_api_and_atomic_writes(){
    let url=test_url().await;
    let old=PgPoolOptions::new().max_connections(2).connect(&url).await.unwrap();
    legacy_v9(&old).await;
    let initial=checks(&old).await;
    let layout=metadata(&old).await;
    assert_eq!(layout.0.len(),3);
    assert_eq!(types(&old).await,vec!["bigint";4]);
    // A legitimate concurrent reader holds the exact old table. Migration
    // must fail boundedly rather than change a moving or unavailable history.
    let mut reader=old.begin().await.unwrap();
    sqlx::query("LOCK TABLE public.op_checks IN ACCESS SHARE MODE").execute(&mut *reader).await.unwrap();
    let error=Db::connect(&url).await.err().expect("concurrent reader must hold rewrite");
    assert!(format!("{error:#}").contains("lock timeout"));
    reader.rollback().await.unwrap();
    assert_eq!(version(&old).await,9);
    assert_eq!(checks(&old).await,initial);
    assert_eq!(metadata(&old).await,layout);
    for (latency,status) in [(-1i64,200i64),(2147483648,200),(0,1000),(0,-1)] {
        sqlx::query("INSERT INTO op_checks VALUES('scalar-fixture','bad',10,0,0,$1,$2,'raw legacy invalid')").bind(latency).bind(status).execute(&old).await.unwrap();
        let snapshot=checks(&old).await;
        let error=Db::connect(&url).await.err().expect("out-of-range historic value must reject migration");
        assert!(format!("{error:#}").contains("outside the supported scalar ranges"));
        assert_eq!(checks(&old).await,snapshot);
        assert_eq!(version(&old).await,9);
        assert_eq!(types(&old).await,vec!["bigint";4]);
        assert_eq!(metadata(&old).await,layout);
        assert!(sqlx::query_scalar::<_,bool>("SELECT to_regclass('public.op_checks_readable') IS NULL").fetch_one(&old).await.unwrap());
        sqlx::query("DELETE FROM op_checks WHERE origin_id='bad'").execute(&old).await.unwrap();
    }
    assert!(sqlx::query("INSERT INTO op_checks VALUES('scalar-fixture','bad',10,2,0,0,200,'invalid flag')").execute(&old).await.is_err());
    let db=Db::connect(&url).await.unwrap();
    assert_eq!(version(&db.pool).await,10);
    assert_eq!(types(&db.pool).await,vec!["smallint","smallint","integer","smallint"]);
    assert_eq!(checks(&db.pool).await,initial);
    assert_eq!(metadata(&db.pool).await,layout);
    let view:Vec<Check>=sqlx::query_as("SELECT site_id,origin_id,ts,ok::int::bigint,eligible::int::bigint,latency::bigint,status_code::bigint,detail FROM op_checks_readable ORDER BY site_id,origin_id,ts").fetch_all(&db.pool).await.unwrap();
    assert_eq!(view,initial);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT retention_days FROM op_settings WHERE id=1").fetch_one(&db.pool).await.unwrap(),30);
    assert!(sqlx::query_scalar::<_,bool>("SELECT 'security_invoker=true'=ANY(reloptions) FROM pg_class WHERE oid='public.op_checks_readable'::regclass").fetch_one(&db.pool).await.unwrap());
    // A disposable role with only a view grant must not acquire source-table
    // privileges. A rollback also removes this synthetic role and grant.
    let role=format!("op_scalar_view_{}",id().replace("-",""));
    assert!(role.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'));
    let mut permission=db.pool.begin().await.unwrap();
    sqlx::query(&format!("CREATE ROLE {role} NOLOGIN")).execute(&mut *permission).await.unwrap();
    sqlx::query(&format!("GRANT SELECT ON public.op_checks_readable TO {role}")).execute(&mut *permission).await.unwrap();
    sqlx::query(&format!("SET LOCAL ROLE {role}")).execute(&mut *permission).await.unwrap();
    let err=sqlx::query("SELECT count(*) FROM public.op_checks_readable").execute(&mut *permission).await.unwrap_err();
    assert_eq!(err.as_database_error().unwrap().code().as_deref(),Some("42501"));
    permission.rollback().await.unwrap();
    let report=db.report_between("scalar-fixture",0,172811).await.unwrap();
    assert_eq!(report.buckets.iter().map(|b|b.total).sum::<i64>(),3);
    assert!(report.buckets.iter().any(|b|b.max_ms==2147483647));
    let metrics=db.metrics_owned_since("admin",0).await.unwrap();
    assert_eq!((metrics[0].total,metrics[0].passed),(2,1));

    // Two batches: the first one really executes, then the second is rejected.
    // Neither history nor runtime or event may be partially committed.
    let mut invalid:Vec<_>=(0..100).map(|i|("fixture-write".into(),Sample{ts:172900+i,ok:true,latency:12,status_code:200,..Default::default()})).collect();
    invalid.push(("fixture-write".into(),Sample{ts:173100,ok:false,latency:2147483648,status_code:200,..Default::default()}));
    let runtime_before:String=sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id='scalar-fixture'").fetch_one(&db.pool).await.unwrap();
    let event=Event::new("scalar-fixture","cloud_observed","synthetic rollback");
    assert!(db.commit("scalar-fixture",&Runtime::default(),&invalid,&[event]).await.unwrap_err().to_string().contains("latency"));
    assert_eq!(checks(&db.pool).await,initial);
    assert_eq!(sqlx::query_scalar::<_,String>("SELECT runtime FROM op_sites WHERE id='scalar-fixture'").fetch_one(&db.pool).await.unwrap(),runtime_before);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT COUNT(*) FROM op_events").fetch_one(&db.pool).await.unwrap(),0);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT COUNT(*) FROM op_notification_outbox").fetch_one(&db.pool).await.unwrap(),0);
    let invalid=vec![("fixture-flag".into(),Sample{ts:173100,ok:true,latency:10,status_code:1000,..Default::default()})];
    assert!(db.commit("scalar-fixture",&Runtime::default(),&invalid,&[]).await.unwrap_err().to_string().contains("status"));
    assert_eq!(checks(&db.pool).await,initial);
    let valid=vec![("@public".into(),Sample{ts:259210,ok:true,eligible:true,latency:12,status_code:200,detail:"fresh known".into(),..Default::default()})];
    db.commit("scalar-fixture",&Runtime::default(),&valid,&[]).await.unwrap();
    assert_eq!(checks(&db.pool).await.len(),4);
    assert_eq!(metadata(&db.pool).await.0.len(),4);
    let restarted=Db::connect(&url).await.unwrap();
    assert_eq!(checks(&restarted.pool).await,checks(&db.pool).await);
    old.close().await;
}

#[tokio::test]
async fn scalar_migration_holds_compression_enabled_legacy_storage(){
    let url=test_url().await;
    let old=PgPoolOptions::new().max_connections(2).connect(&url).await.unwrap();
    legacy_v9(&old).await;
    sqlx::query("ALTER TABLE public.op_checks SET (timescaledb.compress=true,timescaledb.compress_segmentby='site_id,origin_id',timescaledb.compress_orderby='ts DESC')").execute(&old).await.unwrap();
    let before=checks(&old).await;let layout=metadata(&old).await;
    let err=Db::connect(&url).await.err().expect("compression-enabled legacy must hold");
    assert!(format!("{err:#}").contains("compression enabled or compressed chunks"));
    assert_eq!(version(&old).await,9);
    assert_eq!(types(&old).await,vec!["bigint";4]);
    assert_eq!(checks(&old).await,before);
    assert_eq!(metadata(&old).await,layout);
    assert!(sqlx::query_scalar::<_,bool>("SELECT compression_enabled FROM timescaledb_information.hypertables WHERE hypertable_schema='public' AND hypertable_name='op_checks'").fetch_one(&old).await.unwrap());
}

#[tokio::test]
async fn scalar_migration_populated_v9_observes_rewrite_and_preserves_history(){
    let url=test_url().await;
    let old=PgPoolOptions::new().max_connections(3).connect(&url).await.unwrap();
    legacy_v9(&old).await;
    sqlx::raw_sql("INSERT INTO op_checks
        SELECT 'scalar-fixture','history-'||j,86400::bigint*(10+d)+k*60,
        CASE WHEN (d+j+k)%19=0 THEN 0 ELSE 1 END,CASE WHEN (d+j+k)%38=0 THEN 1 ELSE 0 END,
        20+(d+j+k)%100,CASE WHEN (d+j+k)%19=0 THEN 502 ELSE 200 END,'synthetic literal'
        FROM generate_series(0,29)d CROSS JOIN generate_series(0,799)k CROSS JOIN generate_series(0,2)j
        ORDER BY d,k,j").execute(&old).await.unwrap();
    let initial=checks(&old).await;
    assert_eq!(initial.len(),72003);
    let layout=metadata(&old).await;
    assert_eq!(layout.0.len(),33);
    let size_before:(i64,i64,i64,i64)=sqlx::query_as("SELECT table_bytes,index_bytes,toast_bytes,total_bytes FROM hypertable_detailed_size('op_checks'::regclass)").fetch_one(&old).await.unwrap();
    let db_before:i64=sqlx::query_scalar("SELECT pg_database_size(current_database())").fetch_one(&old).await.unwrap();
    let done=Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed=done.clone();
    let monitor_pool=old.clone();
    let monitor=tokio::spawn(async move{
        let mut maximum=db_before;let mut lock_seen=false;let mut samples=0;
        for _ in 0..600 {
            if observed.load(std::sync::atomic::Ordering::SeqCst){break}
            let (size,locked):(i64,bool)=sqlx::query_as("SELECT pg_database_size(current_database()), EXISTS(SELECT 1 FROM pg_locks WHERE relation=to_regclass('public.op_checks') AND mode='AccessExclusiveLock' AND granted)").fetch_one(&monitor_pool).await.unwrap();
            maximum=maximum.max(size);lock_seen|=locked;samples+=1;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (maximum,lock_seen,samples)
    });
    let at=Instant::now();
    let converted=Db::connect(&url).await;
    let elapsed=at.elapsed().as_secs_f64()*1000.;
    done.store(true,std::sync::atomic::Ordering::SeqCst);
    let (peak,lock_seen,samples)=monitor.await.unwrap();
    let db=converted.unwrap();
    assert_eq!(version(&db.pool).await,10);
    assert_eq!(types(&db.pool).await,vec!["smallint","smallint","integer","smallint"]);
    assert_eq!(checks(&db.pool).await,initial);
    assert_eq!(metadata(&db.pool).await,layout);
    let size_after:(i64,i64,i64,i64)=sqlx::query_as("SELECT table_bytes,index_bytes,toast_bytes,total_bytes FROM hypertable_detailed_size('op_checks'::regclass)").fetch_one(&db.pool).await.unwrap();
    let db_after:i64=sqlx::query_scalar("SELECT pg_database_size(current_database())").fetch_one(&db.pool).await.unwrap();
    println!("SCALAR_MIGRATION_REWRITE rows={} chunks={} connect_ms={:.3} size_before={:?} size_after={:?} db_before={} db_after={} observed_db_highwater={} observed_exclusive_lock={} sampled={}",initial.len(),layout.0.len(),elapsed,size_before,size_after,db_before,db_after,peak.max(db_after),lock_seen,samples);
}
