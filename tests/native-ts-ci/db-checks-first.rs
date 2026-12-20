
// Private acceptance fixture body. Append to exact staged src/db.rs only in
// an isolated test worktree, never enable in production or by default.
#[cfg(test)]
#[tokio::test]
#[ignore = "requires isolated scratch native TimescaleDB on loopback"]
async fn timescaledb_commit_checks_first_disjoint_and_rollback() {
    use std::{env::var, sync::Arc, time::Duration};
    // PgPoolOptions uses the application PostgreSQL driver.
    let expected_data = var("ORIGINPILOT_TEST_DATA_DIRECTORY").expect("fixture data directory");
    for (var_name, is_split) in [("ORIGINPILOT_TEST_COLD_ONE", false), ("ORIGINPILOT_TEST_COLD_SPLIT", true)] {
        let url: url::Url = var(var_name).expect("fixture DB URL").parse().expect("URL");
        assert!(matches!(url.scheme(), "postgres" | "postgresql"));
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert!(url.port().is_some());
        let db_name = url.path().trim_start_matches('/');
        assert!(db_name.starts_with("originpilot_fixture_") && db_name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'));
        let guard = PgPoolOptions::new().max_connections(1).connect(url.as_str()).await.expect("loopback fixture only");
        let data: String = sqlx::query_scalar("SELECT current_setting('data_directory')").fetch_one(&guard).await.unwrap();
        assert_eq!(data, expected_data, "refuse to modify another database server");
        let engine: String = sqlx::query_scalar("SELECT current_setting('server_version_num')||'|'||extversion FROM pg_extension WHERE extname='timescaledb'").fetch_one(&guard).await.unwrap();
        assert_eq!(engine, "180004|2.29.1");
        let clean: bool = sqlx::query_scalar("SELECT to_regclass('public.op_checks') IS NULL").fetch_one(&guard).await.unwrap();
        assert!(clean, "database must be new");
        guard.close().await;
        let db = Db::connect(url.as_str()).await.expect("mandatory Timescale bootstrap");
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
                db.commit(&e.site_id, &rt, &samples, std::slice::from_ref(&e)).await.expect("no cold-chunk deadlock or retry");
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

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "disposable native TimescaleDB only"]
async fn dashboard_trigger_matched_write_and_read_latency() {
    fn describe(values:&mut [f64])->(f64,f64) {
        values.sort_by(f64::total_cmp);
        (values[(values.len()+1)/2-1],values[(values.len()*95+99)/100-1])
    }
    for (round,order) in [[false,true],[true,false]].into_iter().enumerate() {
        for enabled in order {
            let name=format!("ORIGINPILOT_FIXTURE_DASHBOARD_{}_{}",round+1,if enabled{"ON"}else{"OFF"});
            let url=std::env::var(name).unwrap();
            let parsed=url::Url::parse(&url).unwrap();
            assert_eq!(parsed.host_str(),Some("127.0.0.1"));
            assert!(parsed.path().starts_with("/op_ts_dashboard_"));
            let expected=std::env::var("ORIGINPILOT_TEST_DATA_DIRECTORY").unwrap();
            let guard=PgPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
            let dir:String=sqlx::query_scalar("SHOW data_directory").fetch_one(&guard).await.unwrap();
            assert_eq!(dir,expected);
            let existing:bool=sqlx::query_scalar("SELECT to_regclass('public.op_checks') IS NOT NULL").fetch_one(&guard).await.unwrap();
            assert!(!existing);
            guard.close().await;
            let mut tagged=parsed.clone();
            tagged.query_pairs_mut().append_pair("application_name","originpilot-dashboard-ab-writer");
            let db=Db::connect(tagged.as_str()).await.unwrap();
            let mut monitor=sqlx::PgConnection::connect(&url).await.unwrap();
            let mut listener=sqlx::postgres::PgListener::connect(&url).await.unwrap();
            listener.listen("originpilot_dashboard_update").await.unwrap();
            let notifications=std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count=notifications.clone();
            let marker=std::sync::Arc::new(tokio::sync::Semaphore::new(0));
            let markers=marker.clone();
            let receiver=tokio::spawn(async move {
                while let Ok(note)=listener.recv().await {
                    if note.payload()=="admin" { count.fetch_add(1,std::sync::atomic::Ordering::Relaxed); }
                    if note.payload()=="fixture-marker" { markers.add_permits(1); }
                }
            });
            use std::sync::atomic::Ordering::Relaxed;
            let ddl=if enabled{"ALTER TABLE op_sites ENABLE TRIGGER op_dashboard_site_update"}
                else{"ALTER TABLE op_sites DISABLE TRIGGER op_dashboard_site_update"};
            sqlx::query(ddl).execute(&db.pool).await.unwrap();
            let base=now()-3500;
            let mut sites=Vec::new();
            for i in 0..4 {
                let mut cfg=crate::tests::config();
                cfg.zone_id=format!("dash-ab-{round}-{i}-{}",id());
                let site=Site{id:id(),config:cfg,runtime:Runtime::default(),has_credentials:false};
                db.create_owned(&site,"","admin").await.unwrap();
                sqlx::query("INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail)
                             SELECT $1, CASE WHEN i%4=0 THEN '@public' ELSE 'synthetic-'|| (i%4)::text END,
                               $2::bigint+i,1,0,22,200,'HTTP 200' FROM generate_series(1,20000) i")
                    .bind(&site.id).bind(base-30000).execute(&db.pool).await.unwrap();
                sites.push(site);
            }
            sqlx::query("SELECT pg_notify('originpilot_dashboard_update','fixture-marker')").execute(&db.pool).await.unwrap();
            tokio::time::timeout(Duration::from_secs(3),marker.acquire()).await.unwrap().unwrap().forget();
            let before=notifications.load(Relaxed);
            use sqlx::Connection as _;
            let (done_tx,mut done_rx)=tokio::sync::watch::channel(false);
            let observer=tokio::spawn(async move {
                let mut seen=std::collections::BTreeMap::<String,u64>::new();
                let mut sampler=tokio::time::interval(Duration::from_millis(7));
                sampler.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut max_scheduler_ms=0.0f64;
                let mut ticks=0usize;
                loop {
                    tokio::select! {
                        _=done_rx.changed()=>break,
                        expected=sampler.tick()=>{
                            ticks+=1;
                            max_scheduler_ms=max_scheduler_ms.max(tokio::time::Instant::now().saturating_duration_since(expected).as_secs_f64()*1000.0);
                            let waits=sqlx::query_as::<_,(String,i64)>(
                              "SELECT COALESCE(wait_event_type||':'||wait_event,'active-no-wait') AS wait,COUNT(*)::bigint
                                 FROM pg_stat_activity WHERE datname=current_database() AND state='active'
                                  AND application_name='originpilot-dashboard-ab-writer' GROUP BY 1")
                                 .fetch_all(&mut monitor).await.unwrap();
                            for (event,clients) in waits { *seen.entry(event).or_default()+=clients as u64; }
                        }
                    }
                }
                (seen,max_scheduler_ms,ticks)
            });
            let mut set=tokio::task::JoinSet::new();
            let next=std::sync::Arc::new(tokio::sync::Barrier::new(5));
            for mut site in sites.clone() {
                let db=db.clone();let b=next.clone();
                set.spawn(async move {
                    let mut writes=Vec::new();
                    let mut reports=Vec::new();
                    b.wait().await;
                    for i in 0..55 {
                        let ts=base+i;
                        site.runtime.last_cycle=ts;
                        let samples=(0..3).map(|j|(format!("check-{j}"),Sample{ts,ok:true,eligible:false,latency:20+j,status_code:200,detail:"HTTP 200".into(),conditions:vec![]})).collect::<Vec<_>>();
                        let t=Instant::now();db.commit(&site.id,&site.runtime,&samples,&[]).await.unwrap();if i>=10{writes.push(t.elapsed().as_secs_f64()*1000.0);}
                        if i%5==4 {
                            let t=Instant::now();
                            let r=db.report(&site.id,24).await.unwrap();
                            if i>=10 {reports.push(t.elapsed().as_secs_f64()*1000.0);}
                            assert_eq!(r.buckets.iter().map(|block|block.total).sum::<i64>(),20000+3*(i+1));
                        }
                    }
                    (writes,reports)
                });
            }
            next.wait().await;
            let mut dashboards=Vec::new();
            for i in 0..23 {
                let t=Instant::now();let metrics=db.metrics_owned("admin").await.unwrap();
                if i>=3 {dashboards.push(t.elapsed().as_secs_f64()*1000.0);}
                assert_eq!(metrics.len(),4);
                assert_eq!(metrics.iter().map(|row|row.total).sum::<i64>(),20000);
                tokio::task::yield_now().await;
            }
            let (mut writes,mut reports)=(Vec::new(),Vec::new());
            while let Some(res)=set.join_next().await {let (w,r)=res.unwrap();writes.extend(w);reports.extend(r);}
            done_tx.send_replace(true);
            let (waits,scheduler,samples)=observer.await.unwrap();
            let slow_25=writes.iter().filter(|&&ms|ms>25.0).count();
            let slow_50=writes.iter().filter(|&&ms|ms>50.0).count();
            println!("ORIGINPILOT_DASHBOARD_WAIT_AB round={} enabled={enabled} samples={samples} scheduler_max_ms={scheduler:.3} writes_over_25ms={slow_25} writes_over_50ms={slow_50} active_wait_samples={waits:?}",round+1);
            let delay=Instant::now()+Duration::from_secs(3);
            while enabled && notifications.load(Relaxed)<before+220 && Instant::now()<delay {tokio::time::sleep(Duration::from_millis(5)).await;}
            let delivered=notifications.load(Relaxed)-before;
            assert_eq!(delivered,if enabled{220}else{0});
            let (w50,w95)=describe(&mut writes);let (r50,r95)=describe(&mut reports);let(d50,d95)=describe(&mut dashboards);
            println!("ORIGINPILOT_DASHBOARD_TRIGGER_AB round={} enabled={enabled} writes_n={} p50={w50:.3} p95={w95:.3} reports_n={} p50={r50:.3} p95={r95:.3} dashboards_n={} p50={d50:.3} p95={d95:.3}",round+1,writes.len(),reports.len(),dashboards.len());
            receiver.abort();
            let _=receiver.await;
        }
    }
}
