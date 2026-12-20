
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
