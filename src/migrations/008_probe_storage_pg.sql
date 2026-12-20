-- PostgreSQL/TimescaleDB only. Execute with -1/ON_ERROR_STOP after stopping all OriginPilot writers.
-- Existing dependency failures and non-representable numeric values abort the whole transaction.
SET LOCAL lock_timeout = '5s';
-- op:statement
SET LOCAL statement_timeout = '10min';
-- op:statement
SELECT pg_advisory_xact_lock(418027310214);
-- op:statement
LOCK TABLE public.op_schema_version, public.op_sites, public.op_checks IN ACCESS EXCLUSIVE MODE;
-- op:statement

DO $migration$
BEGIN
  IF (SELECT version FROM public.op_schema_version WHERE id=1) IS DISTINCT FROM 7 THEN
    RAISE EXCEPTION 'OriginPilot probe migration requires exact schema version 7';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM timescaledb_information.dimensions WHERE hypertable_schema='public'
      AND hypertable_name='op_checks' AND dimension_number=1 AND column_name='ts'
      AND integer_interval > 0
  ) THEN
    RAISE EXCEPTION 'public.op_checks must already be a TimescaleDB integer-ts hypertable';
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.op_checks WHERE ok NOT IN (0,1) OR eligible NOT IN (0,1)
      OR latency NOT BETWEEN -2147483648 AND 2147483647
      OR status_code NOT BETWEEN -32768 AND 32767
  ) THEN
    RAISE EXCEPTION 'probe history contains values outside the exact destination schema';
  END IF;
END
$migration$;
-- op:statement

CREATE FUNCTION public.op_probe_http_detail(status BIGINT,ok BOOLEAN,eligible BOOLEAN,template SMALLINT)
RETURNS TEXT LANGUAGE SQL IMMUTABLE STRICT SET search_path=pg_catalog AS $format$
  SELECT CASE template
    WHEN 1 THEN 'HTTP '||status::TEXT
    WHEN 2 THEN 'HTTP '||status::TEXT||'；响应读取失败'
    WHEN 3 THEN 'HTTP '||status::TEXT||CASE WHEN eligible THEN '；所有切换条件均满足' ELSE '；切换条件未全部满足' END
    WHEN 4 THEN 'HTTP '||status::TEXT||'；响应读取失败'||CASE WHEN eligible THEN '；所有切换条件均满足' ELSE '；切换条件未全部满足' END
  END
$format$;
-- op:statement
CREATE FUNCTION public.op_probe_http_template(status BIGINT,ok BOOLEAN,eligible BOOLEAN,detail TEXT)
RETURNS SMALLINT LANGUAGE SQL IMMUTABLE STRICT SET search_path=pg_catalog AS $format$
  SELECT CASE WHEN status BETWEEN 100 AND 999 THEN CASE
    WHEN detail COLLATE "C"=public.op_probe_http_detail(status,ok,eligible,1::SMALLINT) COLLATE "C" THEN 1::SMALLINT
    WHEN detail COLLATE "C"=public.op_probe_http_detail(status,ok,eligible,2::SMALLINT) COLLATE "C" THEN 2::SMALLINT
    WHEN NOT ok AND detail COLLATE "C"=public.op_probe_http_detail(status,ok,eligible,3::SMALLINT) COLLATE "C" THEN 3::SMALLINT
    WHEN NOT ok AND detail COLLATE "C"=public.op_probe_http_detail(status,ok,eligible,4::SMALLINT) COLLATE "C" THEN 4::SMALLINT
  END END
$format$;
-- op:statement
CREATE TABLE public.op_probe_series (
  id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  site_id TEXT NOT NULL REFERENCES public.op_sites(id) ON DELETE CASCADE,
  origin_id TEXT NOT NULL,
  UNIQUE (site_id, origin_id)
);
-- op:statement

CREATE TABLE public.op_probe_diagnostic (
  id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  value TEXT COLLATE "C" NOT NULL UNIQUE CHECK (octet_length(value) <= 1024)
);
-- op:statement

CREATE TABLE public.op_checks_v8 (
  series_id INTEGER NOT NULL REFERENCES public.op_probe_series(id) ON DELETE CASCADE,
  ts BIGINT NOT NULL,
  ok BOOLEAN NOT NULL,
  eligible BOOLEAN NOT NULL,
  latency INTEGER NOT NULL,
  status_code SMALLINT NOT NULL,
  diagnostic_id INTEGER REFERENCES public.op_probe_diagnostic(id),
  diagnostic_template SMALLINT,
  diagnostic_raw TEXT,
  CHECK (num_nonnulls(diagnostic_id,diagnostic_template,diagnostic_raw)=1),
  CHECK (diagnostic_template IS NULL OR
     (diagnostic_template BETWEEN 1 AND 4 AND status_code BETWEEN 100 AND 999)),
  PRIMARY KEY (series_id, ts) INCLUDE (ok, latency)
);
-- op:statement

SELECT create_hypertable('public.op_checks_v8'::regclass,
  by_range('ts', d.integer_interval), create_default_indexes=>FALSE)::TEXT
FROM timescaledb_information.dimensions d
WHERE d.hypertable_schema='public' AND d.hypertable_name='op_checks' AND d.dimension_number=1;
-- op:statement

CREATE INDEX op_checks_v8_time ON public.op_checks_v8(ts);
-- op:statement

INSERT INTO public.op_probe_series(site_id,origin_id)
SELECT DISTINCT site_id,origin_id FROM public.op_checks ORDER BY site_id,origin_id;
-- op:statement

INSERT INTO public.op_probe_diagnostic(value)
SELECT DISTINCT detail COLLATE "C" FROM public.op_checks
WHERE octet_length(detail)<=1024 AND public.op_probe_http_template(status_code,ok=1,eligible=1,detail) IS NULL
ORDER BY 1;
-- op:statement

INSERT INTO public.op_checks_v8(series_id,ts,ok,eligible,latency,status_code,diagnostic_id,diagnostic_template,diagnostic_raw)
SELECT s.id,c.ts,c.ok=1,c.eligible=1,c.latency::INTEGER,c.status_code::SMALLINT,d.id,f.template,
       CASE WHEN d.id IS NULL AND f.template IS NULL THEN c.detail END
FROM public.op_checks c
JOIN public.op_probe_series s ON (s.site_id,s.origin_id)=(c.site_id,c.origin_id)
CROSS JOIN LATERAL (SELECT public.op_probe_http_template(c.status_code,c.ok=1,c.eligible=1,c.detail) AS template) f
LEFT JOIN public.op_probe_diagnostic d ON f.template IS NULL AND d.value=c.detail COLLATE "C"
ORDER BY c.ts;
-- op:statement

DO $parity$
BEGIN
  -- Map keys and both PKs are unique. Equal counts plus every legacy row
  -- matching typed values proves both directions, without a full second sort.
  IF (SELECT count(*) FROM public.op_checks) <> (SELECT count(*) FROM public.op_checks_v8)
     OR EXISTS (
       SELECT 1 FROM public.op_checks c
       LEFT JOIN public.op_probe_series s ON (s.site_id,s.origin_id)=(c.site_id,c.origin_id)
       LEFT JOIN public.op_checks_v8 n ON (n.series_id,n.ts)=(s.id,c.ts)
       LEFT JOIN public.op_probe_diagnostic d ON d.id=n.diagnostic_id
       WHERE n.series_id IS NULL
          OR (n.ok,n.eligible,n.latency::BIGINT,n.status_code::BIGINT)
             IS DISTINCT FROM (c.ok=1,c.eligible=1,c.latency,c.status_code)
          OR COALESCE(public.op_probe_http_detail(n.status_code::BIGINT,n.ok,n.eligible,n.diagnostic_template),
                      d.value,n.diagnostic_raw) COLLATE "C" IS DISTINCT FROM c.detail COLLATE "C"
     ) THEN
    RAISE EXCEPTION 'OriginPilot probe migration did not preserve exact row values';
  END IF;
END
$parity$;
-- op:statement

DROP TABLE public.op_checks;
-- op:statement
ALTER TABLE public.op_checks_v8 RENAME TO op_checks;
-- op:statement
CREATE FUNCTION public.op_record_probe_batch(
  p_site TEXT,p_origin TEXT[],p_ts BIGINT[],p_ok BOOLEAN[],p_eligible BOOLEAN[],
  p_latency BIGINT[],p_status BIGINT[],p_detail TEXT[]
) RETURNS INTEGER LANGUAGE plpgsql SET search_path=pg_catalog,public AS $write$
DECLARE n INTEGER:=cardinality(p_origin); inserted INTEGER;
BEGIN
  IF n IS NULL OR n NOT BETWEEN 1 AND 100 OR cardinality(p_ts) IS DISTINCT FROM n OR
     cardinality(p_ok) IS DISTINCT FROM n OR cardinality(p_eligible) IS DISTINCT FROM n OR
     cardinality(p_latency) IS DISTINCT FROM n OR cardinality(p_status) IS DISTINCT FROM n OR
     cardinality(p_detail) IS DISTINCT FROM n THEN
    RAISE EXCEPTION 'Invalid typed OriginPilot probe array lengths';
  END IF;

  -- Normal configured series already have stable IDs. Only a new key
  -- touches the mapping table; existing-series batches skip chunk metadata.
  IF EXISTS (SELECT 1 FROM unnest(p_origin) AS v(origin)
             WHERE NOT EXISTS (SELECT 1 FROM public.op_probe_series s WHERE (s.site_id,s.origin_id)=(p_site,v.origin))) THEN
    IF EXISTS (SELECT 1 FROM unnest(p_ts) AS v(ts) WHERE NOT EXISTS (
       SELECT 1 FROM timescaledb_information.chunks c
        WHERE c.hypertable_schema='public' AND c.hypertable_name='op_checks'
          AND c.range_start_integer<=v.ts AND v.ts<c.range_end_integer
    )) THEN
      LOCK TABLE public.op_probe_series IN SHARE ROW EXCLUSIVE MODE;
    END IF;
    INSERT INTO public.op_probe_series(site_id,origin_id)
    SELECT p_site,v.origin FROM unnest(p_origin) AS v(origin)
      WHERE NOT EXISTS (SELECT 1 FROM public.op_probe_series s WHERE (s.site_id,s.origin_id)=(p_site,v.origin))
    GROUP BY v.origin ORDER BY v.origin ON CONFLICT DO NOTHING;
  END IF;

  INSERT INTO public.op_checks(series_id,ts,ok,eligible,latency,status_code,diagnostic_template,diagnostic_raw)
  SELECT s.id,v.ts,v.ok,v.eligible,v.latency::INTEGER,v.status::SMALLINT,f.template,
         CASE WHEN f.template IS NULL THEN v.detail END
  FROM unnest(p_origin,p_ts,p_ok,p_eligible,p_latency,p_status,p_detail)
    WITH ORDINALITY AS v(origin,ts,ok,eligible,latency,status,detail,seq)
  LEFT JOIN public.op_probe_series s ON (s.site_id,s.origin_id)=(p_site,v.origin)
  CROSS JOIN LATERAL (SELECT public.op_probe_http_template(v.status,v.ok,v.eligible,v.detail) AS template) f
  ORDER BY v.seq
  ON CONFLICT(series_id,ts) DO NOTHING;
  GET DIAGNOSTICS inserted=ROW_COUNT;
  RETURN inserted;
END;
$write$;
-- op:statement
UPDATE public.op_schema_version SET version=8 WHERE id=1;
