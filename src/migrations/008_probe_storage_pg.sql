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
  diagnostic_long TEXT,
  CHECK (
    (diagnostic_id IS NOT NULL AND diagnostic_long IS NULL)
    OR (diagnostic_id IS NULL AND diagnostic_long IS NOT NULL AND octet_length(diagnostic_long)>1024)
  ),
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
SELECT DISTINCT detail COLLATE "C" FROM public.op_checks WHERE octet_length(detail)<=1024 ORDER BY 1;
-- op:statement

INSERT INTO public.op_checks_v8(series_id,ts,ok,eligible,latency,status_code,diagnostic_id,diagnostic_long)
SELECT s.id,c.ts,c.ok=1,c.eligible=1,c.latency::INTEGER,c.status_code::SMALLINT,d.id,
       CASE WHEN d.id IS NULL THEN c.detail END
FROM public.op_checks c
JOIN public.op_probe_series s ON (s.site_id,s.origin_id)=(c.site_id,c.origin_id)
LEFT JOIN public.op_probe_diagnostic d ON d.value=c.detail COLLATE "C"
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
          OR COALESCE(d.value,n.diagnostic_long) COLLATE "C" IS DISTINCT FROM c.detail COLLATE "C"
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
UPDATE public.op_schema_version SET version=8 WHERE id=1;
