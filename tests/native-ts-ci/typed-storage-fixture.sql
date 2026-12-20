\set ON_ERROR_STOP on
\set VERBOSITY verbose
-- Disposable test DB only. Do not run on any application or live instance.
DO $fixture$
BEGIN
 IF current_database() !~ '^op7_typed_fixture_[0-9a-f]{8,32}$'
    OR to_regclass('public.op_checks') IS NOT NULL OR current_schema()<>'public' THEN
  RAISE EXCEPTION 'refusing nonfixture or nonempty database';
 END IF;
END
$fixture$;
SET max_parallel_workers_per_gather=0;

CREATE EXTENSION IF NOT EXISTS timescaledb;
CREATE TABLE public.op_schema_version(id BIGINT PRIMARY KEY, version BIGINT NOT NULL);
INSERT INTO public.op_schema_version VALUES(1,7);
CREATE TABLE public.op_sites(id TEXT PRIMARY KEY);
CREATE TABLE public.op_checks(
  site_id TEXT NOT NULL REFERENCES public.op_sites(id) ON DELETE CASCADE,
  origin_id TEXT NOT NULL,
  ts BIGINT NOT NULL,
  ok BIGINT NOT NULL CHECK (ok IN (0,1)),
  eligible BIGINT NOT NULL CHECK (eligible IN (0,1)),
  latency BIGINT NOT NULL,
  status_code BIGINT NOT NULL,
  detail TEXT NOT NULL,
  PRIMARY KEY(site_id,origin_id,ts)
);
SELECT create_hypertable('public.op_checks'::regclass,by_range('ts',86400::BIGINT),create_default_indexes=>FALSE);
CREATE INDEX op_checks_time ON public.op_checks(ts);
CREATE INDEX op_checks_site_time ON public.op_checks(site_id,ts);
CREATE INDEX op_checks_public_metrics ON public.op_checks(site_id,ts,ok,latency) WHERE origin_id='@public';
CREATE TABLE public.op_events(
    id TEXT PRIMARY KEY,site_id TEXT NOT NULL REFERENCES public.op_sites(id) ON DELETE CASCADE,
    ts BIGINT NOT NULL,kind TEXT NOT NULL,message TEXT NOT NULL,
    from_origin TEXT NOT NULL,to_origin TEXT NOT NULL,request_id TEXT NOT NULL
);
INSERT INTO public.op_sites
SELECT '00000000-0000-0000-0000-'||lpad(i::TEXT,12,'0') FROM generate_series(0,18) i;
INSERT INTO public.op_checks
SELECT '00000000-0000-0000-0000-'||lpad((i%19)::TEXT,12,'0'),
       CASE WHEN i%4=0 THEN '@public' ELSE '10000000-0000-0000-0000-'||lpad((i%58)::TEXT,12,'0') END,
       1797700000 + i*2, CASE WHEN i%11=0 THEN 0 ELSE 1 END,
       CASE WHEN i%13=0 THEN 0 ELSE 1 END,i%1800,
       CASE WHEN i%17=0 THEN 0 WHEN i%11=0 THEN 502 ELSE 200 END,
       CASE WHEN i%10000=0 THEN repeat('long unknown transport diagnostic ',55)
            ELSE 'instance reusable probe diagnosis no. '||(i%66)::TEXT END
FROM generate_series(1,120000) i;
INSERT INTO public.op_events VALUES
('a','00000000-0000-0000-0000-000000000000',1797700001,'ddns_confirmed','a','192.0.2.5','2001:0db8::2',''),
('b','00000000-0000-0000-0000-000000000000',1797700002,'future-audit-kind','b','192.0.2.5','origin.example','');
VACUUM (ANALYZE) public.op_checks;
CREATE TEMP TABLE probe_fixture_sizes(label TEXT,size_bytes BIGINT,index_bytes BIGINT);
INSERT INTO probe_fixture_sizes SELECT 'before',total_bytes,index_bytes FROM hypertable_detailed_size('public.op_checks');
CREATE TEMP TABLE probe_fixture_metrics(stage TEXT, label TEXT, ms DOUBLE PRECISION, shared BIGINT);
CREATE TEMP TABLE probe_fixture_plans(label TEXT,before_sql TEXT,after_sql TEXT);
INSERT INTO probe_fixture_plans VALUES
('report', $old$SELECT origin_id,ts/720*720 AS bucket,count(*),sum(ok),sum(eligible),round(avg(latency)),min(latency),max(latency)
FROM op_checks WHERE site_id='00000000-0000-0000-0000-000000000000' AND ts BETWEEN 1797800000 AND 1797886400 GROUP BY origin_id,bucket ORDER BY bucket,origin_id$old$,
$new$SELECT p.origin_id,c.ts/720*720 AS bucket,count(*),count(*) FILTER(WHERE c.ok),count(*) FILTER(WHERE c.eligible),round(avg(c.latency)),min(c.latency),max(c.latency)
FROM op_probe_series p JOIN op_checks c ON c.series_id=p.id WHERE p.site_id='00000000-0000-0000-0000-000000000000' AND c.ts BETWEEN 1797800000 AND 1797886400 GROUP BY p.origin_id,bucket ORDER BY bucket,p.origin_id$new$),
('public', $old$SELECT site_id,count(*),sum(ok),round(avg(latency)) FROM op_checks WHERE origin_id='@public' AND ts>=1797800000 GROUP BY site_id ORDER BY site_id$old$,
$new$SELECT p.site_id,m.total,m.passed,m.avg_ms FROM op_probe_series p CROSS JOIN LATERAL
(SELECT count(*) AS total,count(*) FILTER(WHERE c.ok) AS passed,round(avg(c.latency)) AS avg_ms FROM op_checks c
 WHERE c.series_id=p.id AND c.ts>=1797800000) m
WHERE p.origin_id='@public' AND m.total>0 ORDER BY p.site_id$new$);

CREATE TEMP TABLE probe_fixture_parity(stage TEXT,label TEXT,body JSONB);
CREATE OR REPLACE FUNCTION pg_temp.probe_fixture_phase(stage TEXT) RETURNS VOID LANGUAGE plpgsql AS $phase$
DECLARE row_plan RECORD; command TEXT; result JSON; body JSONB; i INT;
BEGIN
 FOR row_plan IN SELECT * FROM probe_fixture_plans ORDER BY label LOOP
  command:=CASE stage WHEN 'before' THEN row_plan.before_sql ELSE row_plan.after_sql END;
  -- Projection field names can differ for aggregate calls; compare wire values in order.
  EXECUTE 'SELECT jsonb_agg(q::text ORDER BY seq) FROM (SELECT row_number() over () AS seq, ROW(a.*) AS q FROM ('||command||') a) b' INTO body;
  INSERT INTO probe_fixture_parity VALUES(stage,row_plan.label,body);
  FOR i IN 0..11 LOOP
   EXECUTE 'EXPLAIN (ANALYZE,BUFFERS,TIMING OFF,FORMAT JSON) '||command INTO result;
   IF i>0 THEN
    INSERT INTO probe_fixture_metrics VALUES(stage,row_plan.label,
      (result->0->>'Execution Time')::DOUBLE PRECISION,
      (result->0->'Plan'->>'Shared Hit Blocks')::BIGINT+(result->0->'Plan'->>'Shared Read Blocks')::BIGINT);
   END IF;
  END LOOP;
 END LOOP;
END
$phase$;
SELECT pg_temp.probe_fixture_phase('before');

BEGIN;
\ir ../../src/migrations/008_probe_storage_pg.sql
\ir ../../src/migrations/009_event_storage_pg.sql
COMMIT;

VACUUM (ANALYZE) public.op_checks, public.op_probe_series, public.op_probe_diagnostic;
INSERT INTO probe_fixture_sizes
SELECT 'after',total_bytes+pg_total_relation_size('public.op_probe_series')+pg_total_relation_size('public.op_probe_diagnostic'),
       index_bytes+pg_indexes_size('public.op_probe_series')+pg_indexes_size('public.op_probe_diagnostic')
FROM hypertable_detailed_size('public.op_checks');
SELECT pg_temp.probe_fixture_phase('after');

DO $check$
BEGIN
 IF (SELECT count(*) FROM op_checks_readable)<>120000 OR
    (SELECT pg_typeof(kind_code)::TEXT FROM op_events WHERE id='a')<>'smallint' OR
    (SELECT size_bytes FROM probe_fixture_sizes WHERE label='after') >= (SELECT size_bytes FROM probe_fixture_sizes WHERE label='before') OR
    NOT EXISTS (SELECT 1 FROM op_events_readable WHERE id='a' AND kind='ddns_confirmed' AND to_origin='2001:0db8::2' AND to_ip=inet '2001:db8::2') OR
    NOT EXISTS (SELECT 1 FROM op_events_readable WHERE id='b' AND kind='future-audit-kind' AND from_ip IS NULL AND from_origin='192.0.2.5') OR
    EXISTS (SELECT 1 FROM probe_fixture_parity a JOIN probe_fixture_parity b USING(label) WHERE a.stage='before' AND b.stage='after' AND a.body IS DISTINCT FROM b.body)
 THEN RAISE EXCEPTION 'fixture did not preserve exact report, metrics or events'; END IF;
END
$check$;
SELECT * FROM probe_fixture_sizes ORDER BY label;
SELECT stage,label,count(*) AS samples,round(percentile_cont(.95) WITHIN GROUP(ORDER BY ms)::NUMERIC,3) AS p95_ms,
       percentile_cont(.5) WITHIN GROUP(ORDER BY shared) AS median_shared_blocks
FROM probe_fixture_metrics GROUP BY stage,label ORDER BY label,stage;
