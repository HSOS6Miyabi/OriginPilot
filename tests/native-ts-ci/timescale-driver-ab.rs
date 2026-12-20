// Included only by the native A/B CI job in an isolated, eligible test database.
#[tokio::test]
#[ignore = "native A/B workflow only"]
async fn timescale_driver_acceptance_hot_path() {
    let url=std::env::var("OP_DRIVER_BENCH_URL").unwrap();
    let db=bench_connect(&url).await;
    let mut jobs=Vec::new();
    for i in 0..4u8 {
        let mut cfg=crate::tests::config();
        cfg.zone_id=format!("bench-zone-{i}-{}",id());
        let site=Site{id:id(),config:cfg,runtime:Runtime::default(),has_credentials:false};
        db.create(&site,"").await.unwrap();
        jobs.push(site);
    }
    let start=now()-3000;
    for site in &jobs {
        // Keep the production probe layout and tests exactly equal in both arms.
        let mut seed=db.pool.begin().await.unwrap();
        sqlx::query("INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail)
          SELECT $1,CASE WHEN i%4=0 THEN '@public' ELSE 'synthetic-'|| (i%4)::text END,
               $2::bigint+i,1,0,20+(i%20),200,'HTTP 200'
          FROM generate_series(1,20000) i")
            .bind(&site.id).bind(start-32000).execute(&mut *seed).await.unwrap();
        seed.commit().await.unwrap();
    }
    let gate=std::sync::Arc::new(tokio::sync::Barrier::new(4));
    let mut tasks=tokio::task::JoinSet::new();
    for site in jobs.iter().cloned(){
        let worker=db.clone();
        let gate=gate.clone();
        tasks.spawn(async move {
            let mut lat=Vec::new();
            let mut reports=Vec::new();
            gate.wait().await;
            for i in 0..55 {
                let ts=start+i;
                let data=(0..3).map(|j|(format!("benchmark-{j}"),Sample{
                    ts,ok:true,eligible:false,latency:21+j,status_code:200,detail:"HTTP 200".into(),conditions:vec![]
                })).collect::<Vec<_>>();
                let t=Instant::now();
                worker.commit(&site.id,&site.runtime,&data,&[]).await.unwrap();
                if i>=10{lat.push(t.elapsed().as_secs_f64()*1e3);}
                if i%5==4 {
                    let t=Instant::now();
                    let value=worker.report(&site.id,24).await.unwrap();
                    assert_eq!(value.buckets.iter().map(|v|v.total).sum::<i64>(),20000+(i+1)*3);
                    if i>=10{reports.push(t.elapsed().as_secs_f64()*1e3);}
                }
            }
            (lat,reports)
        });
    }
    let (mut times,mut reports)=(Vec::new(),Vec::new());
    while let Some(outcome)=tasks.join_next().await {
       let (a,b)=outcome.unwrap(); times.extend(a); reports.extend(b);
    }
    let mut dashboards=Vec::new();
    for i in 0..17 {
        let t=Instant::now();
        let result=db.metrics().await.unwrap();
        assert_eq!(result.len(),4);
        assert_eq!(result.iter().map(|v|v.total).sum::<i64>(),20000);
        if i>=4 { dashboards.push(t.elapsed().as_secs_f64()*1e3); }
    }
    fn describe(a:&mut [f64])->String {
        a.sort_by(f64::total_cmp);
        format!("n={} p50_ms={:.3} p95_ms={:.3}",a.len(),a[(a.len()+1)/2-1],a[(a.len()*95+99)/100-1])
    }
    println!("ORIGINPILOT_DRIVER_AB writes {} reports {} dashboard {}",describe(&mut times),describe(&mut reports),describe(&mut dashboards));
}
