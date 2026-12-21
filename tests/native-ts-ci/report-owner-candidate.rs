// Exact frozen report_between body; only the owner/metadata read is changed.
// This is a test-only candidate, to include within db.rs in a disposable copy.
async fn report_owner_b(db:&Db, owner:&str, site:&str, since:i64, exclusive_until:i64) -> Result<Report> {
        let persisted=sqlx::query("SELECT s.config,s.runtime FROM op_site_owners o JOIN op_sites s ON s.id=o.site_id WHERE o.site_id=$1 AND o.username=$2")
            .bind(site).bind(owner).fetch_optional(&db.pool).await?;
        ensure!(persisted.is_some(),"synthetic owned fixture must exist");
        let until=exclusive_until-1;
        let bucket_seconds=((exclusive_until-since-1)/120).max(30);
        let rows = sqlx::query("SELECT origin_id, CAST(ts / $1 AS BIGINT)*$1 AS bucket, COUNT(*) AS total, CAST(SUM(ok) AS BIGINT) AS passed, CAST(SUM(eligible) AS BIGINT) AS eligible, CAST(AVG(latency) AS BIGINT) AS avg_ms, MIN(latency) AS min_ms, MAX(latency) AS max_ms FROM op_checks WHERE site_id=$2 AND ts >= $3 AND ts <= $4 GROUP BY origin_id,bucket ORDER BY bucket,origin_id")
            .bind(bucket_seconds).bind(site).bind(since).bind(until).fetch_all(&db.pool).await?;
        let buckets: Result<Vec<_>> = rows.iter().map(|r| Ok(Bucket { origin_id:r.try_get("origin_id")?, ts:r.try_get("bucket")?, total:r.try_get("total")?, passed:r.try_get("passed")?, eligible:r.try_get("eligible")?, avg_ms:r.try_get("avg_ms")?, min_ms:r.try_get("min_ms")?, max_ms:r.try_get("max_ms")? })).collect();
        let events: Result<Vec<_>> = sqlx::query("SELECT id,site_id,ts,kind,message,from_origin,to_origin,request_id FROM op_events WHERE site_id=$1 AND ts >= $2 AND ts <= $3 ORDER BY ts DESC,id LIMIT 200")
            .bind(site).bind(since).bind(until).fetch_all(&db.pool).await?
            .iter().map(event_row).collect();
        // A valid single-homepage monitor has two display mirrors of one
        // physical observation when public monitoring is enabled. Filter the
        // selected history stream before LIMIT, without touching stored rows.
        // Unknown/malformed legacy rows retain the original report semantics.
        let selected=persisted.as_ref().and_then(|r|{
            let (cfg,_)=decode_persisted(r.try_get::<String,_>("config").ok()?.as_str(),r.try_get::<String,_>("runtime").ok()?.as_str()).ok()?;
            if cfg.provider!=Provider::Standalone{return None}
            Some(if crate::features::enabled("public_monitor"){"@public".to_owned()}else{cfg.origins.first()?.id.clone()})
        });
        let failure_rows=if let Some(origin)=selected{
            sqlx::query("SELECT origin_id,ts,latency,status_code,detail FROM op_checks WHERE site_id=$1 AND ts >= $2 AND ts <= $3 AND ok=0 AND origin_id=$4 ORDER BY ts DESC,origin_id LIMIT 30")
                .bind(site).bind(since).bind(until).bind(origin).fetch_all(&db.pool).await?
        }else{
            sqlx::query("SELECT origin_id,ts,latency,status_code,detail FROM op_checks WHERE site_id=$1 AND ts >= $2 AND ts <= $3 AND ok=0 ORDER BY ts DESC,origin_id LIMIT 30")
                .bind(site).bind(since).bind(until).fetch_all(&db.pool).await?
        };
        let failures=failure_rows.iter().map(|r|Ok(FailedCheck{origin_id:r.try_get("origin_id")?,ts:r.try_get("ts")?,latency:r.try_get("latency")?,status_code:r.try_get("status_code")?,detail:r.try_get("detail")?})).collect::<Result<Vec<_>>>()?;
        Ok(Report { failures,since,until,bucket_seconds,buckets:buckets?,events:events? })
    }
