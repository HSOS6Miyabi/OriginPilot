\set ON_ERROR_STOP on
SELECT create_hypertable('public.op_checks'::regclass, by_range('ts',86400::bigint), create_default_indexes=>FALSE);
INSERT INTO op_sites(id,resource_key,config,secret,runtime,updated_at)
SELECT 'fixture-'||i,'fixture-'||i,jsonb_build_object('enabled',false,'mode','monitor','interval',30,'provider',CASE WHEN i%2=0 THEN 'edgeone' ELSE 'bunny' END)::text,'','{}',0
FROM generate_series(1,32) i;
INSERT INTO op_site_owners SELECT id,CASE WHEN split_part(id,'-',2)::int<=16 THEN 'fixture-owner' ELSE 'another-owner' END FROM op_sites;
INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail)
SELECT 'fixture-'||(i%32+1),CASE WHEN i%5=0 THEN '@public' ELSE 'origin-'||(i%3) END,1800000000-i*20,
  CASE WHEN i%13=0 THEN 0 ELSE 1 END,CASE WHEN i%26=0 THEN 1 ELSE 0 END,15+(i%40),
  CASE WHEN i%13=0 THEN 502 ELSE 200 END,'synthetic'
FROM generate_series(1,80000) i;
INSERT INTO op_events
SELECT 'evt-'||i,'fixture-'||(i%32+1),1800000000-i*180,CASE WHEN i%7=0 THEN 'public_down' ELSE 'cloud_observed' END,'synthetic','','',''
FROM generate_series(1,3200) i;
ANALYZE op_checks;
ANALYZE op_events;
ANALYZE op_site_owners;
SELECT pg_stat_statements_reset();
-- Diagnostics only. No p95 is inferred from the aggregate statement collector.
EXPLAIN (ANALYZE,BUFFERS,SUMMARY, TIMING OFF)
SELECT h.id,h.site_id,h.ts,h.kind,h.message,h.from_origin,h.to_origin,h.request_id FROM op_events h JOIN op_site_owners own ON own.site_id=h.site_id
JOIN op_sites s ON s.id=h.site_id
WHERE own.username='fixture-owner' AND h.ts>=1797500000 AND h.ts<1800000000 AND h.kind='public_down' AND s.config::jsonb->>'provider'='edgeone'
ORDER BY h.ts DESC,h.id ASC LIMIT 51;
EXPLAIN (ANALYZE,BUFFERS,SUMMARY,TIMING OFF)
SELECT h.origin_id,h.ts,h.ok,h.eligible,h.latency,h.status_code,h.detail FROM op_checks h JOIN op_site_owners own ON own.site_id=h.site_id
WHERE own.username='fixture-owner' AND h.site_id='fixture-4' AND h.ts>=1798000000 AND h.ts<1800000000 AND h.ok=0 AND h.eligible=1
ORDER BY h.ts DESC,h.origin_id ASC LIMIT 51;
SELECT COUNT(*) FROM op_events h JOIN op_site_owners own ON own.site_id=h.site_id WHERE own.username='fixture-owner' AND h.ts>=1797500000 AND h.ts<1800000000 AND h.kind='public_down';
SELECT COUNT(*) FROM op_checks h JOIN op_site_owners own ON own.site_id=h.site_id WHERE own.username='fixture-owner' AND h.site_id='fixture-4' AND h.ts>=1798000000 AND h.ts<1800000000 AND h.ok=0 AND h.eligible=1;
-- A positive selective check path; the even-numbered fixture-4 above was a zero-match control.
EXPLAIN (ANALYZE,BUFFERS,SUMMARY,TIMING OFF)
SELECT h.origin_id,h.ts,h.ok,h.eligible,h.latency,h.status_code,h.detail FROM op_checks h JOIN op_site_owners own ON own.site_id=h.site_id
WHERE own.username='fixture-owner' AND h.site_id='fixture-5' AND h.ts>=1798000000 AND h.ts<1800000000 AND h.ok=0 AND h.eligible=1
ORDER BY h.ts DESC,h.origin_id ASC LIMIT 51;
DO $
BEGIN
  IF (SELECT COUNT(*) FROM op_checks h JOIN op_site_owners own ON own.site_id=h.site_id WHERE own.username='fixture-owner' AND h.site_id='fixture-5' AND h.ts>=1798000000 AND h.ts<1800000000 AND h.ok=0 AND h.eligible=1) < 51 THEN
    RAISE EXCEPTION 'positive combined probe filter did not return a full page';
  END IF;
END $;
SELECT queryid,calls,rows,shared_blks_hit,shared_blks_read,temp_blks_written,round(total_exec_time::numeric,3) AS aggregate_ms
FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database())
ORDER BY total_exec_time DESC LIMIT 8;
