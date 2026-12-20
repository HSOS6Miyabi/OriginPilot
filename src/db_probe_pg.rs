use crate::model::Sample;
use anyhow::Result;
use sqlx::{Any, Transaction};

pub const DELETE_OWNED: &str = "DELETE FROM op_checks WHERE series_id IN (SELECT p.id FROM op_probe_series p JOIN op_site_owners o ON o.site_id=p.site_id WHERE o.username=$1)";
pub const DELETE_SITE: &str = "DELETE FROM op_checks WHERE series_id IN (SELECT id FROM op_probe_series WHERE site_id=$1)";
pub const OWNED_METRICS: &str = "SELECT p.site_id,m.total,m.passed,m.avg_ms FROM op_site_owners o JOIN op_probe_series p ON p.site_id=o.site_id CROSS JOIN LATERAL (SELECT COUNT(*) AS total,COUNT(*) FILTER (WHERE c.ok) AS passed,CAST(AVG(c.latency) AS BIGINT) AS avg_ms FROM op_checks c WHERE c.series_id=p.id AND c.ts >= $2) m WHERE o.username=$1 AND p.origin_id='@public' AND m.total>0";
pub const PUBLIC_METRICS: &str = "SELECT p.site_id,m.total,m.passed,m.avg_ms FROM op_probe_series p CROSS JOIN LATERAL (SELECT COUNT(*) AS total,COUNT(*) FILTER (WHERE c.ok) AS passed,CAST(AVG(c.latency) AS BIGINT) AS avg_ms FROM op_checks c WHERE c.series_id=p.id AND c.ts >= $1) m WHERE p.origin_id='@public' AND m.total>0";
pub const REPORT: &str = "SELECT p.origin_id,CAST(c.ts / $1 AS BIGINT)*$1 AS bucket,COUNT(*) AS total,COUNT(*) FILTER (WHERE c.ok) AS passed,COUNT(*) FILTER (WHERE c.eligible) AS eligible,CAST(AVG(c.latency) AS BIGINT) AS avg_ms,CAST(MIN(c.latency) AS BIGINT) AS min_ms,CAST(MAX(c.latency) AS BIGINT) AS max_ms FROM op_probe_series p JOIN op_checks c ON c.series_id=p.id WHERE p.site_id=$2 AND c.ts >= $3 AND c.ts <= $4 GROUP BY p.origin_id,bucket ORDER BY bucket,p.origin_id";
pub const PRUNE: &str = "DELETE FROM op_checks WHERE ts < $1 AND (series_id,ts) IN (SELECT series_id,ts FROM op_checks WHERE ts < $1 ORDER BY ts LIMIT $2)";

/// Exactly one native prepared batch call, with typed parameters and no
/// repeated text serialization or per-check network lookups.
pub async fn commit_checks(tx:&mut Transaction<'_,Any>,site:&str,samples:&[(String,Sample)]) -> Result<()> {
    const TYPES:[&str;7]=["TEXT","BIGINT","BOOLEAN","BOOLEAN","BIGINT","BIGINT","TEXT"];
    for batch in samples.chunks(100) {
        let n=batch.len();
        let mut arrays=Vec::with_capacity(TYPES.len());
        for (i,typ) in TYPES.iter().enumerate() {
            let params=(0..n).map(|j|format!("${}::{typ}",2+i*n+j)).collect::<Vec<_>>().join(",");
            arrays.push(format!("ARRAY[{params}]"));
        }
        let sql=format!("SELECT public.op_record_probe_batch($1::TEXT,{})", arrays.join(","));
        let mut query=sqlx::query(&sql).bind(site);
        for (id,_) in batch {query=query.bind(id);}
        for (_,s) in batch {query=query.bind(s.ts);}
        for (_,s) in batch {query=query.bind(s.ok);}
        for (_,s) in batch {query=query.bind(s.eligible);}
        for (_,s) in batch {query=query.bind(s.latency);}
        for (_,s) in batch {query=query.bind(s.status_code);}
        for (_,s) in batch {query=query.bind(&s.detail);}
        query.execute(&mut **tx).await?;
    }
    Ok(())
}
