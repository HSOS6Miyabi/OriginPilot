// Include alongside report_owner_candidate.rs only in an isolated disposable
// checkout of the exact approved tree. Never include in the product build.
async fn report_owner_a(db:&Db,owner:&str,site:&str,from:i64,until:i64)->Result<Report>{
    ensure!(db.owner(site).await?.as_deref()==Some(owner),"synthetic owned fixture must exist");
    db.report_between(site,from,until).await
}
#[derive(Clone,Debug,Default)]
struct ReportOwnerStats{calls:i64,rows:i64,ms:f64,hits:i64,reads:i64,wal:i64}
async fn report_owner_stats(db:&Db)->HashMap<String,ReportOwnerStats>{
    let q=r#"SELECT category,COALESCE(sum(calls),0)::bigint calls,
        COALESCE(sum(rows),0)::bigint rows,COALESCE(sum(total_exec_time),0)::double precision ms,
        COALESCE(sum(shared_blks_hit),0)::bigint hits,COALESCE(sum(shared_blks_read),0)::bigint reads,
        COALESCE(sum(wal_bytes),0)::bigint wal
        FROM (SELECT CASE
          WHEN lower(query) LIKE 'select username from op_site_owners where site_id=%' THEN 'owner'
          WHEN lower(query) LIKE 'select config,runtime from op_sites where id=%' THEN 'meta'
          WHEN lower(query) LIKE 'select s.config,s.runtime from op_site_owners o join op_sites s on s.id=o.site_id where o.site_id=%' THEN 'owner_meta'
          WHEN lower(query) LIKE 'select origin_id, cast(ts / %' THEN 'buckets'
          WHEN lower(query) LIKE 'select id,site_id,ts,kind,message,from_origin,to_origin,request_id from op_events where site_id=%' THEN 'events'
          WHEN lower(query) LIKE 'select origin_id,ts,latency,status_code,detail from op_checks where site_id=%' THEN 'failures' END category,
          calls,rows,total_exec_time,shared_blks_hit,shared_blks_read,wal_bytes
          FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database())) s
        WHERE category IS NOT NULL GROUP BY category"#;
    sqlx::query(q).fetch_all(&db.pool).await.unwrap().into_iter().map(|r|{
        (r.get("category"),ReportOwnerStats{calls:r.get("calls"),rows:r.get("rows"),ms:r.get("ms"),
            hits:r.get("hits"),reads:r.get("reads"),wal:r.get("wal")})
    }).collect()
}
fn report_owner_quantile(a:&mut [f64],pct:usize)->f64{
    a.sort_by(f64::total_cmp);
    a[(a.len()*pct).div_ceil(100)-1]
}
#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="dedicated disposable native Timescale report A/B only"]
async fn report_owner_metadata_ab(){
    assert_eq!(std::env::var("ORIGINPILOT_DISPOSABLE_CI").as_deref(),Ok("1"));
    crate::features::init().unwrap();
    let enabled=crate::features::enabled("public_monitor");
    assert_eq!(enabled,std::env::var("REPORT_OWNER_EXPECT_PUBLIC").unwrap()=="1");
    let db=test_db().await; // creates a unique op_test_ database on explicit test control service
    let current:String=sqlx::query_scalar("SELECT current_database()::text").fetch_one(&db.pool).await.unwrap();
    assert!(current.starts_with("op_test_"));
    sqlx::query("CREATE EXTENSION IF NOT EXISTS pg_stat_statements").execute(&db.pool).await.unwrap();
    let preloaded:String=sqlx::query_scalar("SHOW shared_preload_libraries").fetch_one(&db.pool).await.unwrap();
    assert!(preloaded.contains("pg_stat_statements"));
    let owner="admin";
    let anchor=1_700_006_400i64;
    let mut cases=Vec::new();
    for (i,label) in ["regular","pure","legacy","empty"].into_iter().enumerate(){
        let mut cfg=crate::tests::config();
        cfg.domain=format!("report-fixture-{i}.example.com");
        cfg.zone_id=format!("report-fixture-zone-{i}");
        if label=="pure"{
            cfg.provider=Provider::Standalone;cfg.mode=Mode::Monitor;cfg.zone_id.clear();
            cfg.public_url=format!("https://{}/",cfg.domain);
            cfg.origins.truncate(1);cfg.origins[0].target=cfg.domain.clone();
            cfg.origins[0].health_url=cfg.public_url.clone();
            cfg.validate(&Credentials::default()).unwrap();
        }
        let site=Site{id:id(),config:cfg,runtime:Runtime::default(),has_credentials:false};
        db.create_owned(&site,"",owner).await.unwrap();
        if label=="legacy"{
            let mut raw=serde_json::to_value(&site.config).unwrap();
            raw["provider"]=serde_json::json!("future-legacy");
            sqlx::query("UPDATE op_sites SET config=$1 WHERE id=$2")
                .bind(raw.to_string()).bind(&site.id).execute(&db.pool).await.unwrap();
        }
        if label!="empty"{
            let mut streams=site.config.origins.iter().map(|o|o.id.clone()).collect::<Vec<_>>();
            streams.push("@public".into());
            for stream in streams{
                sqlx::query(r#"INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail)
                    SELECT $1,$2,ts,CASE WHEN (ts>= $3-180 AND ts< $3) OR ts%7=0 THEN 0 ELSE 1 END,
                    CASE WHEN (ts>= $3-180 AND ts< $3) OR ts%7=0 THEN 1 ELSE 0 END,10+(ts%101),
                    CASE WHEN (ts>= $3-180 AND ts< $3) OR ts%7=0 THEN 502 ELSE 200 END,'synthetic sample'
                    FROM (SELECT generate_series($3::bigint-90*86400-1,$3::bigint+1,1800) ts
                      UNION SELECT generate_series($3::bigint-180,$3::bigint+1)
                      UNION SELECT unnest(ARRAY[$3::bigint-90*86400-1,$3::bigint-90*86400,
                        $3::bigint-86400-1,$3::bigint-86400,$3::bigint-3600-1,$3::bigint-3600])) t"#)
                    .bind(&site.id).bind(&stream).bind(anchor).execute(&db.pool).await.unwrap();
            }
            sqlx::query(r#"INSERT INTO op_events(id,site_id,ts,kind,message,from_origin,to_origin,request_id)
                SELECT $1||'-event-'||i::text,$1,$2::bigint-i/2,
                CASE WHEN i%2=0 THEN 'origin_down' ELSE 'public_down' END,
                'synthetic event','','','' FROM generate_series(0,241) i"#)
                .bind(&site.id).bind(anchor).execute(&db.pool).await.unwrap();
        }
        cases.push((label,site.id,site.config.origins[0].id.clone()));
    }
    let count=|| async {sqlx::query_as::<_,(i64,i64)>("SELECT (SELECT count(*) FROM op_checks),(SELECT count(*) FROM op_events)").fetch_one(&db.pool).await.unwrap()};
    let initial=count().await;
    let mut oracle=HashMap::new();
    for (label,site,origin) in &cases{
        for hours in [1i64,24,2160]{
            let from=anchor-hours*3600;
            let a=report_owner_a(&db,owner,site,from,anchor).await.unwrap();
            let b=report_owner_b(&db,owner,site,from,anchor).await.unwrap();
            assert_eq!(a.since,from);assert_eq!(a.until,anchor-1);
            let expected_rows:i64=sqlx::query_scalar("SELECT count(*) FROM op_checks WHERE site_id=$1 AND ts >= $2 AND ts < $3")
                .bind(site).bind(from).bind(anchor).fetch_one(&db.pool).await.unwrap();
            assert_eq!(a.buckets.iter().map(|x|x.total).sum::<i64>(),expected_rows);
            if *label=="pure"{
                assert_eq!(a.failures.len(),30);
                let stream=if enabled{"@public"}else{origin.as_str()};
                assert!(a.failures.iter().all(|r|r.origin_id==stream && r.ts<anchor));
                assert_eq!(a.failures[0].ts,anchor-1);
                assert_eq!(a.failures[29].ts,anchor-30);
            }else if *label=="empty"{
                assert!(a.failures.is_empty()&&a.buckets.is_empty()&&a.events.is_empty());
            }else{
                assert_eq!(a.failures.len(),30);
                assert!(a.failures.iter().map(|r|&r.origin_id).collect::<std::collections::HashSet<_>>().len()>1);
            }
            if *label!="empty"{
                assert_eq!(a.events.len(),200);
                assert!(a.events.iter().all(|e|e.ts>=from&&e.ts<anchor));
                assert!(a.events.windows(2).all(|p|p[0].ts>p[1].ts||(p[0].ts==p[1].ts&&p[0].id<=p[1].id)));
            }
            let val=serde_json::to_value(&a).unwrap();
            assert_eq!(val,serde_json::to_value(b).unwrap());
            oracle.insert((site.clone(),hours),val);
        }
        // Additional one-hour no-history and exact-boundary windows.
        let a=report_owner_a(&db,owner,site,anchor,anchor+1).await.unwrap();
        let b=report_owner_b(&db,owner,site,anchor,anchor+1).await.unwrap();
        assert_eq!(a.since,anchor);assert_eq!(a.until,anchor);
        assert_eq!(serde_json::to_value(a).unwrap(),serde_json::to_value(b).unwrap());
    }
    let oracle=Arc::new(oracle);
    let mut sequence_index=0;
    for arm in ['A','B','B','A','B','A','A','B']{
        sequence_index+=1;
        // Independent warmups in same connection pool, outside measured counters.
        for (_,site,_) in &cases{
            for hours in [1i64,24,2160]{
                if arm=='A'{report_owner_a(&db,owner,site,anchor-hours*3600,anchor).await.unwrap();}
                else{report_owner_b(&db,owner,site,anchor-hours*3600,anchor).await.unwrap();}
            }
        }
        let before=report_owner_stats(&db).await;
        let gate=Arc::new(tokio::sync::Barrier::new(cases.len()));
        let mut tasks=tokio::task::JoinSet::new();
        for (label,site,_) in cases.iter().cloned(){
            let db=db.clone();let gate=gate.clone();let expected=oracle.clone();
            tasks.spawn(async move{
                let mut results:HashMap<i64,Vec<f64>>=HashMap::new();
                gate.wait().await;
                for i in 0..30{
                    let hours=[1i64,24,2160][i%3];
                    let t=Instant::now();
                    let r=if arm=='A'{report_owner_a(&db,owner,&site,anchor-hours*3600,anchor).await.unwrap()}
                          else{report_owner_b(&db,owner,&site,anchor-hours*3600,anchor).await.unwrap()};
                    let ms=t.elapsed().as_secs_f64()*1000.0;
                    assert_eq!(serde_json::to_value(r).unwrap(),expected[&(site.clone(),hours)]);
                    results.entry(hours).or_default().push(ms);
                }
                (label,results)
            });
        }
        let mut total=Vec::new();
        while let Some(result)=tasks.join_next().await{
            let (label,groups)=result.unwrap();
            for (hours,mut l) in groups{
                total.extend(l.iter().copied());
                println!("REPORT_OWNER_AB_WORKER arm={arm} seq={sequence_index} class={label} hours={hours} n={} p50_ms={:.4} p95_ms={:.4}",
                    l.len(),report_owner_quantile(&mut l,50),report_owner_quantile(&mut l,95));
            }
        }
        let after=report_owner_stats(&db).await;
        let n=total.len() as i64;assert_eq!(n,120);
        for class in ["owner","meta","owner_meta","buckets","events","failures"]{
            let a=after.get(class).cloned().unwrap_or_default();
            let b=before.get(class).cloned().unwrap_or_default();
            let expect=match class{"owner"|"meta" if arm=='B'=>0,"owner_meta" if arm=='A'=>0,_=>n};
            let calls=a.calls-b.calls;assert_eq!(calls,expect,"category {class}");
            // Read-only statements may set hint bits; measure WAL, do not fabricate zero.
            println!("REPORT_OWNER_AB_PG arm={arm} seq={sequence_index} category={class} calls={calls} rows={} exec_ms={:.4} hits={} reads={} wal={}",
                a.rows-b.rows,a.ms-b.ms,a.hits-b.hits,a.reads-b.reads,a.wal-b.wal);
        }
        println!("REPORT_OWNER_AB_RESULT arm={arm} seq={sequence_index} public={enabled} n={} p50_ms={:.4} p95_ms={:.4} p99_ms={:.4}",
            total.len(),report_owner_quantile(&mut total,50),report_owner_quantile(&mut total,95),report_owner_quantile(&mut total,99));
    }
    assert_eq!(initial,count().await,"report reads must not change source history");
    println!("REPORT_OWNER_AB_PASS public={enabled} accurate_report_json=true owner_meta_only=true");
}