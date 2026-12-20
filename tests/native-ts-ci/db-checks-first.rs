
// Private acceptance fixture body. Append to exact staged src/db.rs only in
// an isolated test worktree, never enable in production or by default.
#[cfg(test)]
#[tokio::test]
#[ignore = "requires isolated scratch native TimescaleDB on loopback"]
async fn timescaledb_commit_checks_first_disjoint_and_rollback() {
    use std::{env::var, sync::Arc, time::Duration};
    sqlx::any::install_default_drivers();
    let expected_data = var("ORIGINPILOT_TEST_DATA_DIRECTORY").expect("fixture data directory");
    for (var_name, is_split) in [("ORIGINPILOT_TEST_COLD_ONE", false), ("ORIGINPILOT_TEST_COLD_SPLIT", true)] {
        let url: url::Url = var(var_name).expect("fixture DB URL").parse().expect("URL");
        assert!(matches!(url.scheme(), "postgres" | "postgresql"));
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert!(url.port().is_some());
        let db_name = url.path().trim_start_matches('/');
        assert!(db_name.starts_with("originpilot_fixture_") && db_name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'));
        let guard = AnyPoolOptions::new().max_connections(1).connect(url.as_str()).await.expect("loopback fixture only");
        let data: String = sqlx::query_scalar("SELECT current_setting('data_directory')").fetch_one(&guard).await.unwrap();
        assert_eq!(data, expected_data, "refuse to modify another database server");
        let engine: String = sqlx::query_scalar("SELECT current_setting('server_version_num')||'|'||extversion FROM pg_extension WHERE extname='timescaledb'").fetch_one(&guard).await.unwrap();
        assert_eq!(engine, "180004|2.29.1");
        let clean: bool = sqlx::query_scalar("SELECT to_regclass('public.op_checks') IS NULL").fetch_one(&guard).await.unwrap();
        assert!(clean, "database must be new");
        guard.close().await;
        let db = Db::connect("postgresql", url.as_str()).await.expect("mandatory Timescale bootstrap");
        let absent: i64 = sqlx::query_scalar("SELECT count(*) FROM timescaledb_information.chunks WHERE hypertable_schema='public' AND hypertable_name='op_checks'").fetch_one(&db.pool).await.unwrap();
        assert_eq!(absent, 0);
        for n in 0..8 {
            let name = format!("fixture-site-{n}");
            sqlx::query("INSERT INTO op_sites (id,resource_key,config,secret,runtime,updated_at) VALUES ($1,$2,'{}','','{}',0)")
                .bind(&name).bind(format!("fixture-key-{n}")).execute(&db.pool).await.unwrap();
        }

        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut jobs = tokio::task::JoinSet::new();
        const START: i64 = 1_736_350_001;
        fn probe(ts: i64) -> Sample {
            Sample { ts, ok: true, eligible: true, latency: 48, status_code: 200, detail: "fixture".into(), conditions: vec![] }
        }
        fn event(n: usize, at: i64) -> Event {
            Event { id: format!("fixture-event-{n}"), site_id: format!("fixture-site-{n}"), ts: at, kind: "fixture".into(), message: "fixture".into(), from_origin: String::new(), to_origin: String::new(), request_id: String::new() }
        }
        for n in 0..8 {
            let db = db.clone();
            let barrier = barrier.clone();
            jobs.spawn(async move {
                let ts = START + if is_split && n % 2 == 1 { 86400 } else { 0 };
                let rt = Runtime { last_cycle: ts, ..Default::default() };
                let e = event(n, ts);
                let samples = [("@public".into(), probe(ts)), ("origin".into(), probe(ts))];
                barrier.wait().await;
                if let Err(error)=db.commit(&e.site_id,&rt,&samples,std::slice::from_ref(&e)).await {
                    let code=error.downcast_ref::<sqlx::Error>()
                        .and_then(sqlx::Error::as_database_error).and_then(|e|e.code());
                    eprintln!("OP7_COLD_WIRE_SQLSTATE {}",code.as_deref().unwrap_or("unknown"));
                    panic!("cold-chunk write failed");
                }
            });
        }
        tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(r) = jobs.join_next().await { r.unwrap(); }
        }).await.expect("no stalled commit");
        for (query, expected) in [
            ("SELECT count(*) FROM op_checks", 16_i64),
            ("SELECT count(*) FROM op_events", 8),
            ("SELECT count(*) FROM op_notification_outbox", 0),
        ] {
            assert_eq!(sqlx::query_scalar::<_,i64>(query).fetch_one(&db.pool).await.unwrap(), expected);
        }
        let chunk_count: i64 = sqlx::query_scalar("SELECT count(*) FROM timescaledb_information.chunks WHERE hypertable_schema='public' AND hypertable_name='op_checks'").fetch_one(&db.pool).await.unwrap();
        assert_eq!(chunk_count, if is_split { 2 } else { 1 });

        let duplicate = event(0, START+1);
        let changed = Runtime { last_cycle: START+1, ..Default::default() };
        let error = db.commit(&duplicate.site_id, &changed, &[("@public".into(), probe(START+1))], std::slice::from_ref(&duplicate)).await.expect_err("duplicate event rejection");
        let sql_error = error.downcast_ref::<sqlx::Error>().expect("direct SQL error");
        assert_eq!(sql_error.as_database_error().and_then(|e| e.code()).as_deref(), Some("23505"));
        let saved: String = sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(&duplicate.site_id).fetch_one(&db.pool).await.unwrap();
        assert_eq!(serde_json::from_str::<Runtime>(&saved).unwrap().last_cycle, START);
        let partial: i64 = sqlx::query_scalar("SELECT count(*) FROM op_checks WHERE ts=$1").bind(START+1).fetch_one(&db.pool).await.unwrap();
        assert_eq!(partial, 0, "sample and runtime rolled back together");
        for n in 0..8 {
            let expected = START + if is_split && n % 2 == 1 { 86400 } else { 0 };
            let saved: String = sqlx::query_scalar("SELECT runtime FROM op_sites WHERE id=$1").bind(format!("fixture-site-{n}")).fetch_one(&db.pool).await.unwrap();
            assert_eq!(serde_json::from_str::<Runtime>(&saved).unwrap().last_cycle, expected);
        }
        db.pool.close().await;
    }
}


// Isolated benchmark: real Db::commit for both the legacy SQL flavor and
// the current Timescale schema. This alias only lives in this test.
#[cfg(test)]
#[tokio::test]
#[ignore = "requires two disposable pinned TimescaleDB databases"]
async fn timescaledb_compare_legacy_typed_hot_writes() {
    use std::env::var;
    struct RestoreHook(Option<Box<dyn Fn(&std::panic::PanicHookInfo<'_>)+Send+Sync>>);
    impl Drop for RestoreHook {
        fn drop(&mut self) { if !std::thread::panicking() { if let Some(hook)=self.0.take() { std::panic::set_hook(hook); } } }
    }
    let _restore=RestoreHook(Some(std::panic::take_hook()));
    std::panic::set_hook(Box::new(|info|{
        let msg=info.payload().downcast_ref::<String>().map(String::as_str)
            .or_else(||info.payload().downcast_ref::<&str>().copied()).unwrap_or("");
        let code=regex::Regex::new(r#"code:\s*"([A-Z0-9]{5})""#).unwrap().captures(msg)
            .and_then(|m|m.get(1)).map(|m|m.as_str()).unwrap_or("unknown");
        let line=info.location().map(|l|l.line()).unwrap_or(0);
        eprintln!("OP7_HOT_PANIC line={line} sqlstate={code}");
    }));
    sqlx::any::install_default_drivers();
    let expected_data=var("ORIGINPILOT_TEST_DATA_DIRECTORY").unwrap();
    let legacy_url=var("ORIGINPILOT_TYPED_COMPARE_LEGACY").unwrap();
    let typed_url=var("ORIGINPILOT_TYPED_COMPARE_TYPED").unwrap();
    const LANES:usize=4;
    const RUNS:usize=45;
    const START:i64=1_797_700_000;
    let mut databases=Vec::new();
    for (label,text) in [("legacy",legacy_url),("typed",typed_url)] {
        eprintln!("OP7_HOT_PHASE prepare-{label}");
        let url:url::Url=text.parse().unwrap();
        assert!(matches!(url.scheme(),"postgres"|"postgresql"));
        assert_eq!(url.host_str(),Some("127.0.0.1"));
        assert!(url.path().starts_with(&format!("/op7_write_fixture_{label}_")));
        let pool=AnyPoolOptions::new().max_connections(8).connect(url.as_str()).await.unwrap();
        let identity:String=sqlx::query_scalar("SELECT current_setting('data_directory')").fetch_one(&pool).await.unwrap();
        assert_eq!(identity,expected_data);
        let preexisting:bool=sqlx::query_scalar("SELECT to_regclass('public.op_checks') IS NOT NULL").fetch_one(&pool).await.unwrap();
        assert!(!preexisting);
        let db=if label=="legacy" {
            for ddl in [include_str!("schema.sql"),include_str!("migrations/002_report_index.sql"),
                        include_str!("migrations/003_notifications.sql"),include_str!("migrations/004_public_metrics_index.sql"),
                        include_str!("migrations/005_public_metrics_covering_index.sql"),include_str!("migrations/006_site_owners.sql")] {
                sqlx::raw_sql(ddl).execute(&pool).await.unwrap();
            }
            sqlx::query("SELECT create_hypertable('public.op_checks'::regclass,by_range('ts',86400::BIGINT),create_default_indexes=>FALSE)::TEXT")
                .execute(&pool).await.unwrap();
            Db{pool,kind:"legacy-sql-fixture".to_owned(),schedules:Arc::default()}
        } else { Db::connect("postgresql",url.as_str()).await.unwrap() };
        for i in 0..LANES {
            let site=format!("fixture-site-{i}");
            sqlx::query("INSERT INTO op_sites(id,resource_key,config,secret,runtime,updated_at) VALUES($1,$2,'{}','','{}',$3)")
                .bind(&site).bind(&site).bind(START).execute(&db.pool).await.unwrap();
            sqlx::query("INSERT INTO op_site_owners(site_id,username) VALUES($1,'admin')")
                .bind(&site).execute(&db.pool).await.unwrap();
            let rt=Runtime::default();
            for step in 0..4 {
                let data=fixture_write_samples(START+step);
                db.commit(&site,&rt,&data,&[]).await.unwrap();
            }
        }
        eprintln!("OP7_HOT_PHASE warmed-{label}");
        databases.push((label,db));
    }
    for round in 0..2 {
        for order in 0..databases.len() {
            let (label,db)=&databases[if round==0 { order } else {databases.len()-1-order}];
            eprintln!("OP7_HOT_PHASE writers-{label}-{round}");
            let start=START+100+i64::from(round)*1000;
            let gate=Arc::new(tokio::sync::Barrier::new(LANES));
            let mut tasks=tokio::task::JoinSet::new();
            for lane in 0..LANES {
                let d=db.clone(); let gate=gate.clone();
                tasks.spawn(async move {
                    let site=format!("fixture-site-{lane}");
                    let rt=Runtime::default();
                    gate.wait().await;
                    let mut took=Vec::new();
                    for i in 0..RUNS {
                        let ts=start+i as i64;
                        let samples=fixture_write_samples(ts);
                        let events=if i%13==0 {vec![Event::new(&site,"origin_down","synthetic")]} else {Vec::new()};
                        let before=Instant::now();
                        d.commit(&site,&rt,&samples,&events).await.unwrap();
                        took.push(before.elapsed().as_secs_f64()*1000.0);
                    }
                    took
                });
            }
            let mut took=Vec::new();
            while let Some(r)=tasks.join_next().await {took.extend(r.unwrap());}
            assert_eq!(took.len(),LANES*RUNS);
            took.sort_by(f64::total_cmp);
            let total:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks").fetch_one(&db.pool).await.unwrap();
            assert_eq!(total,((4+(1+round as usize)*RUNS)*LANES*3) as i64);
            let events:i64=sqlx::query_scalar("SELECT count(*) FROM op_events").fetch_one(&db.pool).await.unwrap();
            assert_eq!(events,(LANES*(1+round as usize)*4) as i64);
            println!("OP7_TYPED_WRITE_P95 label={label} round={round} samples={} p50_ms={:.3} p95_ms={:.3}",
                took.len(),took[took.len()/2],took[(took.len()*95).div_ceil(100)-1]);
        }
    }
}

#[cfg(test)]
fn fixture_write_samples(ts:i64)->Vec<(String,Sample)> {
    ["@public","origin-common-ipv4","origin-common-ipv6"].into_iter().enumerate().map(|(i,id)|
        (id.into(),Sample{ ts, ok:i<2, eligible:i==2, latency:25+i as i64,status_code:if i==2 {0}else{200},
                          detail:if i==2 {"synthetic transport diagnostic".into()}else{"synthetic HTTP success".into()},
                          conditions:Vec::new() })).collect()
}
