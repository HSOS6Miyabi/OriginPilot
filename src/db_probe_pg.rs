use crate::db::placeholders;
use crate::model::Sample;
use anyhow::Result;
use sqlx::{Any, Transaction};

pub const DELETE_OWNED: &str = "DELETE FROM op_checks WHERE series_id IN (SELECT p.id FROM op_probe_series p JOIN op_site_owners o ON o.site_id=p.site_id WHERE o.username=$1)";
pub const DELETE_SITE: &str = "DELETE FROM op_checks WHERE series_id IN (SELECT id FROM op_probe_series WHERE site_id=$1)";
pub const OWNED_METRICS: &str = "SELECT p.site_id,m.total,m.passed,m.avg_ms FROM op_site_owners o JOIN op_probe_series p ON p.site_id=o.site_id CROSS JOIN LATERAL (SELECT COUNT(*) AS total,COUNT(*) FILTER (WHERE c.ok) AS passed,CAST(AVG(c.latency) AS BIGINT) AS avg_ms FROM op_checks c WHERE c.series_id=p.id AND c.ts >= $2) m WHERE o.username=$1 AND p.origin_id='@public' AND m.total>0";
pub const PUBLIC_METRICS: &str = "SELECT p.site_id,m.total,m.passed,m.avg_ms FROM op_probe_series p CROSS JOIN LATERAL (SELECT COUNT(*) AS total,COUNT(*) FILTER (WHERE c.ok) AS passed,CAST(AVG(c.latency) AS BIGINT) AS avg_ms FROM op_checks c WHERE c.series_id=p.id AND c.ts >= $1) m WHERE p.origin_id='@public' AND m.total>0";
pub const REPORT: &str = "SELECT p.origin_id,CAST(c.ts / $1 AS BIGINT)*$1 AS bucket,COUNT(*) AS total,COUNT(*) FILTER (WHERE c.ok) AS passed,COUNT(*) FILTER (WHERE c.eligible) AS eligible,CAST(AVG(c.latency) AS BIGINT) AS avg_ms,CAST(MIN(c.latency) AS BIGINT) AS min_ms,CAST(MAX(c.latency) AS BIGINT) AS max_ms FROM op_probe_series p JOIN op_checks c ON c.series_id=p.id WHERE p.site_id=$2 AND c.ts >= $3 AND c.ts <= $4 GROUP BY p.origin_id,bucket ORDER BY bucket,p.origin_id";
pub const PRUNE: &str = "DELETE FROM op_checks WHERE ts < $1 AND (series_id,ts) IN (SELECT series_id,ts FROM op_checks WHERE ts < $1 ORDER BY ts LIMIT $2)";

// A first Timescale chunk can require SHARE ROW EXCLUSIVE on its FK
// parents to install inherited constraints. When a chunk is truly missing,
// obtain those locks *before* either concurrent writer owns ROW EXCLUSIVE
// from dictionary registration. Existing chunks stay on the parallel path.
async fn lock_cold_dictionary_tables(tx:&mut Transaction<'_,Any>,samples:&[(String,Sample)]) -> Result<()> {
    let mut timestamps: Vec<i64> = samples.iter().map(|(_,s)|s.ts).collect();
    timestamps.sort_unstable();
    timestamps.dedup();
    for group in timestamps.chunks(100) {
        let values=(1..=group.len()).map(|n|format!("(${n}::BIGINT)")).collect::<Vec<_>>().join(",");
        let sql=format!("SELECT EXISTS(SELECT 1 FROM (VALUES {values}) AS probe(t)
            WHERE NOT EXISTS (
                SELECT 1 FROM timescaledb_information.chunks c
                WHERE c.hypertable_schema='public' AND c.hypertable_name='op_checks'
                  AND c.range_start_integer<=probe.t AND probe.t<c.range_end_integer
            ))");
        let mut query=sqlx::query_scalar::<_,bool>(&sql);
        for time in group {query=query.bind(*time);}
        if query.fetch_one(&mut **tx).await? {
            sqlx::query("LOCK TABLE public.op_probe_series, public.op_probe_diagnostic IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut **tx).await?;
            break;
        }
    }
    Ok(())
}

pub async fn commit_checks(tx: &mut Transaction<'_, Any>, site: &str, samples: &[(String, Sample)]) -> Result<()> {
    lock_cold_dictionary_tables(tx,samples).await?;
    // Register every short diagnostic that this app writes once per site
    // transaction. SQL distinguishes a NULL long alternative from the exact
    // empty short diagnostic; no text is normalized or replaced.
    let mut origins: Vec<&str> = samples.iter().map(|(id, _)| id.as_str()).collect();
    origins.sort_unstable();
    origins.dedup();
    for group in origins.chunks(100) {
        let sql=format!("INSERT INTO op_probe_series(site_id,origin_id)
            SELECT $1,v.origin::TEXT FROM (VALUES {}) AS v(origin)
            WHERE NOT EXISTS (SELECT 1 FROM op_probe_series p WHERE p.site_id=$1 AND p.origin_id=v.origin::TEXT)
            ORDER BY v.origin::TEXT COLLATE \"C\" ON CONFLICT DO NOTHING",
            (2..=group.len()+1).map(|n|format!("(${n}::TEXT)")).collect::<Vec<_>>().join(","));
        let mut query=sqlx::query(&sql).bind(site);
        for s in group {query=query.bind(*s);}
        query.execute(&mut **tx).await?;
    }
    let mut details: Vec<&str> = samples.iter().map(|(_, s)| s.detail.as_str()).filter(|s| s.len() <= 1024).collect();
    details.sort_unstable();
    details.dedup();
    for group in details.chunks(100) {
        let sql=format!("INSERT INTO op_probe_diagnostic(value)
            SELECT v.detail::TEXT FROM (VALUES {}) AS v(detail)
            WHERE NOT EXISTS (SELECT 1 FROM op_probe_diagnostic d WHERE d.value=v.detail::TEXT COLLATE \"C\")
            ORDER BY v.detail::TEXT COLLATE \"C\" ON CONFLICT DO NOTHING",placeholders(group.len(),1));
        let mut query=sqlx::query(&sql);
        for s in group {query=query.bind(*s);}
        query.execute(&mut **tx).await?;
    }
    for batch in samples.chunks(100) {
        // Bind integers at the API's old width, then cast on insert. PostgreSQL
        // aborts atomically instead of truncating unexpected out-of-range values.
        // Preserve legacy first-input-wins semantics for duplicate sample keys.
        let rows=(0..batch.len()).map(|row| {
            let n=row*8;
            format!("(${}::TEXT,${}::BIGINT,${}::BOOLEAN,${}::BOOLEAN,${}::BIGINT,${}::BIGINT,${}::TEXT,${}::INTEGER)",
                n+1,n+2,n+3,n+4,n+5,n+6,n+7,n+8)
        }).collect::<Vec<_>>().join(",");
        let sql=format!(
            "INSERT INTO op_checks(series_id,ts,ok,eligible,latency,status_code,diagnostic_id,diagnostic_long)
             SELECT p.id,v.ts::BIGINT,v.ok::BOOLEAN,v.eligible::BOOLEAN,v.latency::INTEGER,v.status::SMALLINT,d.id,
                    CASE WHEN d.id IS NULL THEN v.detail::TEXT END
               FROM (VALUES {rows}) AS v(origin,ts,ok,eligible,latency,status,detail,seq)
               LEFT JOIN op_probe_series p ON p.site_id=${site_param} AND p.origin_id=v.origin::TEXT
               LEFT JOIN op_probe_diagnostic d ON d.value=v.detail::TEXT COLLATE \"C\"
               ORDER BY v.seq::INTEGER
               ON CONFLICT(series_id,ts) DO NOTHING",site_param=8*batch.len()+1);
        let mut query = sqlx::query(&sql);
        for (i, (origin,s)) in batch.iter().enumerate() {
            query=query.bind(origin).bind(s.ts).bind(s.ok).bind(s.eligible).bind(s.latency).bind(s.status_code).bind(&s.detail).bind(i as i32);
        }
        query.bind(site).execute(&mut **tx).await?;
    }
    Ok(())
}
