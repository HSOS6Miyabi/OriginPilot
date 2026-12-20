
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
            let ddl=if enabled{"ALTER TABLE op_events ENABLE TRIGGER op_dashboard_events_committed"}
                else{"ALTER TABLE op_events DISABLE TRIGGER op_dashboard_events_committed"};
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
            // Drain the same listener to a commit-ordered marker; raw probes must not notify.
            let _=delay;
            sqlx::query("SELECT pg_notify('originpilot_dashboard_update','fixture-marker')").execute(&db.pool).await.unwrap();
            tokio::time::timeout(Duration::from_secs(3),marker.acquire()).await.unwrap().unwrap().forget();
            let delivered=notifications.load(Relaxed)-before;
            assert_eq!(delivered,0);
            let (w50,w95)=describe(&mut writes);let (r50,r95)=describe(&mut reports);let(d50,d95)=describe(&mut dashboards);
            println!("ORIGINPILOT_DASHBOARD_TRIGGER_AB round={} enabled={enabled} writes_n={} p50={w50:.3} p95={w95:.3} reports_n={} p50={r50:.3} p95={r95:.3} dashboards_n={} p50={d50:.3} p95={d95:.3}",round+1,writes.len(),reports.len(),dashboards.len());
            receiver.abort();
            let _=receiver.await;
        }
    }
}

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "private matched dashboard HTTP/probe fixture"]
async fn dashboard_busy_http_and_probe_match() {
    use crate::{dashboard_updates, engine, App};
    use sha2::{Digest,Sha256};
    use tokio::time::{sleep_until,timeout,timeout_at,Instant as Clock};
    use tokio::sync::{Barrier,Mutex,RwLock,Semaphore};
    fn p95_ms(values:&mut [f64])->f64{
        assert!(!values.is_empty());values.sort_by(f64::total_cmp);values[(values.len()*95+99)/100-1]
    }
    async fn hint(response:&mut reqwest::Response,buffer:&mut Vec<u8>){
        loop{
            if let Some(i)=buffer.windows(2).position(|b|b==b"\n\n"){
                let frame=buffer.drain(..i+2).collect::<Vec<_>>();
                if frame.split(|&b|b==b'\n').any(|line|line==b"event: invalidate"){return;}
                assert!(!frame.split(|&b|b==b'\n').any(|line|line==b"event: session-ended"));
            }else{
                let data=response.chunk().await.unwrap().expect("SSE closed during authorized measurement");
                buffer.extend_from_slice(&data);
                assert!(buffer.len()<8192);
            }
        }
    }
    async fn get(client:&reqwest::Client, addr:&str, cookie:&str, foreign:bool)->(f64,i64){
        let t=Instant::now();
        let body=client.get(format!("{addr}/api/overview")).header("cookie",cookie).timeout(Duration::from_secs(8))
            .send().await.unwrap().error_for_status().unwrap().json::<serde_json::Value>().await.unwrap();
        let sites=body["sites"].as_array().unwrap();
        let metrics=body["metrics"].as_array().unwrap();
        assert_eq!(sites.len(),if foreign{0}else{4});
        assert_eq!(metrics.len(),if foreign{0}else{4});
        (t.elapsed().as_secs_f64()*1e3,metrics.iter().map(|m|m["total"].as_i64().unwrap()).sum())
    }
    let profile=std::env::var("ORIGINPILOT_DASH_EVENTS_PROFILE").unwrap();
    assert!(matches!(profile.as_str(),"rare"|"burst"));
    let rare=profile=="rare";
    for (round,order) in [[false,true],[true,false]].into_iter().enumerate(){
        for enabled in order{
            let key=format!("ORIGINPILOT_FIXTURE_DASH_HTTP_{}_{}",round+1,if enabled{"ON"}else{"OFF"});
            let url=std::env::var(key).unwrap();
            let parsed=url::Url::parse(&url).unwrap();
            assert_eq!(parsed.host_str(),Some("127.0.0.1"));
            assert!(parsed.path().starts_with("/op_ts_dash_http_"));
            let expected=std::env::var("ORIGINPILOT_TEST_DATA_DIRECTORY").unwrap();
            let guard=PgPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
            let dir:String=sqlx::query_scalar("SHOW data_directory").fetch_one(&guard).await.unwrap();assert_eq!(dir,expected);
            let fresh:bool=sqlx::query_scalar("SELECT to_regclass('public.op_checks') IS NULL").fetch_one(&guard).await.unwrap();assert!(fresh);
            guard.close().await;
            let db=Db::connect(&url).await.unwrap();
            let pg_profile:(String,String,String)=sqlx::query_as(
                "SELECT current_setting('shared_preload_libraries'), current_setting('pg_stat_statements.track'), extversion FROM pg_extension WHERE extname='pg_stat_statements'")
                .fetch_one(&db.pool).await.unwrap();
            assert!(pg_profile.0.split(',').map(str::trim).any(|m|m=="timescaledb"));
            assert!(pg_profile.0.split(',').map(str::trim).any(|m|m=="pg_stat_statements"));
            assert!(matches!(pg_profile.1.as_str(),"top"|"all"));
            if !enabled {sqlx::query("ALTER TABLE op_events DISABLE TRIGGER op_dashboard_events_committed").execute(&db.pool).await.unwrap();}
            let baseline_time=now()-3000;
            let mut sites=Vec::new();
            for i in 0..4 {
                let mut cfg=crate::tests::config();cfg.zone_id=format!("real-http-{round}-{i}-{}",id());cfg.enabled=false;
                let site=Site{id:id(),config:cfg,runtime:Runtime::default(),has_credentials:false};
                db.create_owned(&site,"","admin").await.unwrap();
                sqlx::query("INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail)
                    SELECT $1,CASE WHEN i%4=0 THEN '@public' ELSE 'historical-'||(i%4)::text END,
                           $2::bigint+i,1,0,20,200,'synthetic' FROM generate_series(1,20000) i")
                    .bind(&site.id).bind(baseline_time-30000).execute(&db.pool).await.unwrap();
                sites.push(site);
            }
            sqlx::query("INSERT INTO op_auth_accounts(username,password_hash) VALUES('foreign-observer','synthetic-not-a-login')")
                .execute(&db.pool).await.unwrap();
            let mut tokens=Vec::new();
            for user in ["admin","admin","admin","admin","foreign-observer"] {
                let raw=crate::token();let hash=Sha256::digest(raw.as_bytes());
                sqlx::query("INSERT INTO op_auth_sessions(token_digest,username,expires_at) VALUES($1,$2,$3)")
                    .bind(hash.to_vec()).bind(user).bind(now()+120).execute(&db.pool).await.unwrap();
                tokens.push((format!("op_session={raw}"),user!="admin"));
            }
            // All following comparisons have identical live PostgreSQL collection. Do not query
            // statistics while timing; reset this new fixture database only before clients start.
            sqlx::query("SELECT pg_stat_statements_reset(0::oid,(SELECT oid FROM pg_database WHERE datname=current_database()),0::bigint)::text")
                .execute(&db.pool).await.unwrap();
            let a=Arc::new(App{
                db:RwLock::new(Some(db.clone())),bootstrap:db.pool.clone(),vault:Vault::new(&[23;32]).unwrap(),
                data:std::env::temp_dir(),prepared_db:db.clone(),setup_token:Mutex::new(String::new()),setup_lock:Mutex::new(()),
                password:RwLock::new(String::new()),login_attempts:Mutex::new(HashMap::new()),registration_attempts:Mutex::new((0,0)),
                account_lock:Mutex::new(()),password_permits:Arc::new(Semaphore::new(1)),site_creation_lock:Mutex::new(()),
                manual_probe_permits:Semaphore::new(1),locks:Mutex::new(HashMap::new()),account_gates:Mutex::new(HashMap::new()),
                prober:engine::Prober::new().unwrap(),cloud_client:engine::client_builder().build().unwrap(),
                cloud_permits:Semaphore::new(1),notification_lock:Mutex::new(()),notification_wake:tokio::sync::Notify::new(),
                updates:dashboard_updates::Updates::new(),
            });
            let listener_app=a.clone();
            let notices=tokio::spawn(async move {listener_app.updates.listen(&listener_app.bootstrap).await});
            let tcp=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address=format!("http://{}",tcp.local_addr().unwrap());
            let router=axum::Router::new().route("/api/overview",axum::routing::get(crate::overview))
                .route("/api/overview/updates",axum::routing::get(dashboard_updates::subscribe)).with_state(a.clone());
            let web=tokio::spawn(async move{axum::serve(tcp,router).await.unwrap();});
            let gate=Arc::new(Barrier::new(10)); // Main, four writers, four same-owner clients, distinct owner.
            let mut writers=tokio::task::JoinSet::new();
            for (writer_i,mut site) in sites.into_iter().enumerate(){
                let gate=gate.clone();let db=db.clone();
                writers.spawn(async move {
                    gate.wait().await;let start=Clock::now();let mut times=Vec::new();
                    for i in 0..60 {
                        sleep_until(start+Duration::from_millis(i as u64*175)).await;
                        let ts=baseline_time+i;
                        site.runtime.last_cycle=ts;
                        let data=["@public","health-a","health-b"].into_iter().map(|o|(o.to_owned(),Sample{
                            ts,ok:true,eligible:false,latency:21,status_code:200,detail:"synthetic".into(),conditions:vec![]
                        })).collect::<Vec<_>>();
                        // Two durable transition bursts per writer; remaining raw cycles are quiet.
                        let mut events=Vec::new();
                        if (rare && writer_i==0 && i==25) || (!rare && (i==12||i==41)) {
                            let mut event=Event::new(&site.id,if i==12{"origin_down"}else{"origin_up"},"synthetic durable transition");
                            event.ts=ts;events.push(event);
                        }
                        let t=Instant::now();db.commit(&site.id,&site.runtime,&data,&events).await.unwrap();
                        if i>=5{times.push(t.elapsed().as_secs_f64()*1000.0);}
                    }
                    times
                });
            }
            let mut clients=tokio::task::JoinSet::new();
            for (cookie,foreign) in tokens {
                let gate=gate.clone();let addr=address.clone();
                clients.spawn(async move{
                    let client=reqwest::Client::builder().no_proxy().build().unwrap();
                    let mut buffer=Vec::new();
                    let mut stream=if enabled {
                        let deadline=Clock::now()+Duration::from_secs(5);
                        let mut response=loop {
                            let response=timeout_at(deadline,client.get(format!("{addr}/api/overview/updates"))
                                .header("cookie",&cookie).header("x-originpilot-request","1").send()).await.unwrap().unwrap();
                            if response.status()!=503{break response.error_for_status().unwrap();}
                            sleep_until(Clock::now()+Duration::from_millis(50)).await;
                            assert!(Clock::now()<deadline);
                        };
                        timeout(Duration::from_secs(4),hint(&mut response,&mut buffer)).await.unwrap();
                        Some(response)
                    }else{None};
                    let (_,first)=get(&client,&addr,&cookie,foreign).await;
                    assert_eq!(first,if foreign{0}else{20000});
                    gate.wait().await;let start=Clock::now();let end=start+Duration::from_millis(11750);
                    let mut times=Vec::new();let mut previous=first;let mut steps=1;
                    loop {
                        if let Some(ref mut response)=stream {
                            if timeout_at(end,hint(response,&mut buffer)).await.is_err(){break;}
                            assert!(!foreign,"foreign owner received another account's probe invalidation");
                        } else {
                            let next=start+Duration::from_secs(5*steps);
                            if next>=end {break;}
                            sleep_until(next).await;steps+=1;
                        }
                        let (elapsed,count)=get(&client,&addr,&cookie,foreign).await;
                        assert!(count>=previous);
                        previous=count;
                        if !foreign {times.push(elapsed);}
                    }
                    if !foreign {assert!(previous>first && !times.is_empty());}
                    (times,foreign)
                });
            }
            timeout(Duration::from_secs(12),gate.wait()).await.expect("fixture clients must attach before writes");
            let mut http=Vec::new();let mut writers_ms=Vec::new();let mut observers=0;
            while let Some(task)=clients.join_next().await {
                let (times,foreign)=task.unwrap();if !foreign {observers+=1;http.extend(times);}
            }
            while let Some(task)=writers.join_next().await{writers_ms.extend(task.unwrap());}
            assert_eq!(observers,4);assert_eq!(writers_ms.len(),220);
            assert!((4..=12).contains(&http.len()));
            let activity:(i64,i64,i64,i64,i64)=sqlx::query_as(
                "SELECT COALESCE(SUM(calls) FILTER(WHERE ltrim(lower(query)) LIKE 'insert into op_checks%'),0)::bigint,
                        COALESCE(SUM(calls) FILTER(WHERE lower(query) LIKE '%count(*) as total%sum(c.ok)%'),0)::bigint,
                        COALESCE(SUM(shared_blks_hit),0)::bigint, COALESCE(SUM(shared_blks_read),0)::bigint,
                        COALESCE(SUM(calls) FILTER(WHERE ltrim(lower(query)) LIKE 'insert into op_events%'),0)::bigint
                 FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database())")
                .fetch_one(&db.pool).await.unwrap();
            assert_eq!(activity.0,240);
            assert_eq!(activity.4,if rare{1}else{8});
            assert!(activity.1>=http.len() as i64+4);
            println!("ORIGINPILOT_DASHBOARD_HTTP_STATS profile={profile} round={} enabled={enabled} extension={} track={} probe_inserts={} metrics_calls={} shared_hits={} shared_reads={} durable_event_inserts={}",
                round+1,pg_profile.2,pg_profile.1,activity.0,activity.1,activity.2,activity.3,activity.4);
            let slow=writers_ms.iter().filter(|&&ms|ms>25.0).count();
            println!("ORIGINPILOT_DASHBOARD_HTTP_MATCH profile={profile} round={} enabled={enabled} writes_n={} p95_write_ms={:.3} writes_over_25ms={slow} http_n={} p95_http_ms={:.3}",
                round+1,writers_ms.len(),p95_ms(&mut writers_ms),http.len(),p95_ms(&mut http));
            a.updates.stop();web.abort();notices.abort();let _=web.await;let _=notices.await;
        }
    }
}
