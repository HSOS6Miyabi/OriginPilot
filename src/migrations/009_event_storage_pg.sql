-- PostgreSQL/TimescaleDB only; use the same stopped-writer transaction as v8.
SET LOCAL lock_timeout = '5s';
-- op:statement
SET LOCAL statement_timeout = '10min';
-- op:statement
SELECT pg_advisory_xact_lock(418027310214);
-- op:statement
LOCK TABLE public.op_schema_version, public.op_events IN ACCESS EXCLUSIVE MODE;
-- op:statement

DO $migration$
BEGIN
  IF current_setting('server_version_num')::INTEGER < 150000 THEN
    RAISE EXCEPTION 'OriginPilot typed event storage requires PostgreSQL 15 or newer';
  END IF;
  IF (SELECT version FROM public.op_schema_version WHERE id=1) IS DISTINCT FROM 8 THEN
    RAISE EXCEPTION 'OriginPilot typed event migration requires exact schema version 8';
  END IF;
END
$migration$;
-- op:statement

CREATE TYPE public.op_event_kind AS ENUM (
  'all_down','cloud_error','cloud_observed',
  'origin_down','origin_suppressed','origin_unknown','origin_up',
  'public_down','public_up',
  'switch_accepted','switch_confirmed','switch_deferred','switch_error',
  'switch_requested','switch_simulated','switch_timeout',
  'ddns_confirmed','ddns_error','ddns_requested','ddns_timeout'
);
-- op:statement

ALTER TABLE public.op_events
  ADD COLUMN kind_code public.op_event_kind,
  ADD COLUMN from_ip INET,
  ADD COLUMN to_ip INET,
  ADD CONSTRAINT op_event_kind_store_once CHECK (kind_code IS NULL OR kind=''),
  ADD CONSTRAINT op_event_from_host CHECK (from_ip IS NULL OR masklen(from_ip)=CASE family(from_ip) WHEN 4 THEN 32 ELSE 128 END),
  ADD CONSTRAINT op_event_to_host CHECK (to_ip IS NULL OR masklen(to_ip)=CASE family(to_ip) WHEN 4 THEN 32 ELSE 128 END);
-- op:statement

-- Event origin fields are not universally IPs. Only verified DDNS event
-- kinds pass through this parser, and only full IPv4 or IPv6 host literals.
CREATE FUNCTION public.op_ddns_event_ip(value TEXT) RETURNS INET
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $ip$
BEGIN
  IF value ~ '^[0-9]{1,3}([.][0-9]{1,3}){3}

CREATE FUNCTION public.op_event_structure() RETURNS TRIGGER LANGUAGE plpgsql
SET search_path=pg_catalog,public AS $store$
BEGIN
  NEW.kind_code := CASE
    WHEN NEW.kind = ANY(enum_range(NULL::public.op_event_kind)::TEXT[])
    THEN NEW.kind::public.op_event_kind
  END;
  NEW.from_ip := NULL;
  NEW.to_ip := NULL;
  IF NEW.kind_code IN ('ddns_confirmed','ddns_error','ddns_requested','ddns_timeout') THEN
    NEW.from_ip := public.op_ddns_event_ip(NEW.from_origin);
    NEW.to_ip := public.op_ddns_event_ip(NEW.to_origin);
    -- inet canonicalizes spelling. Keep only an unusual original spelling
    -- if its exact API value differs from the native address representation.
    IF host(NEW.from_ip) = NEW.from_origin THEN NEW.from_origin := ''; END IF;
    IF host(NEW.to_ip) = NEW.to_origin THEN NEW.to_origin := ''; END IF;
  END IF;
  IF NEW.kind_code IS NOT NULL THEN NEW.kind := ''; END IF;
  RETURN NEW;
END
$store$;

CREATE TRIGGER op_events_encode_insert BEFORE INSERT ON public.op_events
FOR EACH ROW EXECUTE FUNCTION public.op_event_structure();

-- Do not install an UPDATE trigger that would reinterpret already-normalized
-- values; run this one narrowly for the backfill and remove it.
CREATE TRIGGER op_events_encode_backfill BEFORE UPDATE ON public.op_events
FOR EACH ROW EXECUTE FUNCTION public.op_event_structure();

CREATE TEMP TABLE op_events_v9_parity ON COMMIT DROP AS
SELECT id,kind,from_origin,to_origin FROM public.op_events;

UPDATE public.op_events SET kind=kind;
DROP TRIGGER op_events_encode_backfill ON public.op_events;

DO $parity$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_temp.op_events_v9_parity old
    JOIN public.op_events e USING(id)
    WHERE (COALESCE(e.kind_code::TEXT,e.kind),
           COALESCE(NULLIF(e.from_origin,''),host(e.from_ip),''),
           COALESCE(NULLIF(e.to_origin,''),host(e.to_ip),''))
      IS DISTINCT FROM (old.kind,old.from_origin,old.to_origin)
  ) THEN
    RAISE EXCEPTION 'OriginPilot typed event migration did not preserve exact API values';
  END IF;
END
$parity$;

-- Database inspection projections only. Security-invoker access must not
-- expose rows that the caller could not select from the underlying tables.
-- OFFSET 0 makes each view read-only, including its direct column references.
CREATE VIEW public.op_checks_readable WITH (security_invoker=true) AS
SELECT s.site_id,s.origin_id,c.ts,CASE WHEN c.ts BETWEEN -62135596800 AND 253402300799
            THEN to_timestamp(c.ts::DOUBLE PRECISION) END AS checked_at,
       c.ok,c.eligible,c.latency AS latency_ms,c.status_code,
       COALESCE(d.value,c.diagnostic_long) AS detail
FROM public.op_checks c
JOIN public.op_probe_series s ON s.id=c.series_id
LEFT JOIN public.op_probe_diagnostic d ON d.id=c.diagnostic_id
OFFSET 0;

CREATE VIEW public.op_events_readable WITH (security_invoker=true) AS
SELECT e.id,e.site_id,e.ts,CASE WHEN e.ts BETWEEN -62135596800 AND 253402300799
            THEN to_timestamp(e.ts::DOUBLE PRECISION) END AS occurred_at,
       COALESCE(e.kind_code::TEXT,e.kind) AS kind,e.message,
       COALESCE(NULLIF(e.from_origin,''),host(e.from_ip),'') AS from_origin,
       COALESCE(NULLIF(e.to_origin,''),host(e.to_ip),'') AS to_origin,
       e.from_ip,e.to_ip,e.request_id
FROM public.op_events e OFFSET 0;

REVOKE ALL ON public.op_checks_readable, public.op_events_readable FROM PUBLIC;
UPDATE public.op_schema_version SET version=9 WHERE id=1;
 OR
     (strpos(value, ':')>0 AND value ~ '^[0-9a-fA-F:.]+

CREATE FUNCTION public.op_event_structure() RETURNS TRIGGER LANGUAGE plpgsql
SET search_path=pg_catalog,public AS $store$
BEGIN
  NEW.kind_code := CASE
    WHEN NEW.kind = ANY(enum_range(NULL::public.op_event_kind)::TEXT[])
    THEN NEW.kind::public.op_event_kind
  END;
  NEW.from_ip := NULL;
  NEW.to_ip := NULL;
  IF NEW.kind_code IN ('ddns_confirmed','ddns_error','ddns_requested','ddns_timeout') THEN
    NEW.from_ip := public.op_ddns_event_ip(NEW.from_origin);
    NEW.to_ip := public.op_ddns_event_ip(NEW.to_origin);
    -- inet canonicalizes spelling. Keep only an unusual original spelling
    -- if its exact API value differs from the native address representation.
    IF host(NEW.from_ip) = NEW.from_origin THEN NEW.from_origin := ''; END IF;
    IF host(NEW.to_ip) = NEW.to_origin THEN NEW.to_origin := ''; END IF;
  END IF;
  IF NEW.kind_code IS NOT NULL THEN NEW.kind := ''; END IF;
  RETURN NEW;
END
$store$;

CREATE TRIGGER op_events_encode_insert BEFORE INSERT ON public.op_events
FOR EACH ROW EXECUTE FUNCTION public.op_event_structure();

-- Do not install an UPDATE trigger that would reinterpret already-normalized
-- values; run this one narrowly for the backfill and remove it.
CREATE TRIGGER op_events_encode_backfill BEFORE UPDATE ON public.op_events
FOR EACH ROW EXECUTE FUNCTION public.op_event_structure();

CREATE TEMP TABLE op_events_v9_parity ON COMMIT DROP AS
SELECT id,kind,from_origin,to_origin FROM public.op_events;

UPDATE public.op_events SET kind=kind;
DROP TRIGGER op_events_encode_backfill ON public.op_events;

DO $parity$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_temp.op_events_v9_parity old
    JOIN public.op_events e USING(id)
    WHERE (COALESCE(e.kind_code::TEXT,e.kind),
           COALESCE(NULLIF(e.from_origin,''),host(e.from_ip),''),
           COALESCE(NULLIF(e.to_origin,''),host(e.to_ip),''))
      IS DISTINCT FROM (old.kind,old.from_origin,old.to_origin)
  ) THEN
    RAISE EXCEPTION 'OriginPilot typed event migration did not preserve exact API values';
  END IF;
END
$parity$;

UPDATE public.op_schema_version SET version=9 WHERE id=1;
) THEN
    RETURN value::INET;
  END IF;
  RETURN NULL;
EXCEPTION WHEN invalid_text_representation THEN
  RETURN NULL;
END
$ip$;
-- op:statement

CREATE FUNCTION public.op_event_structure() RETURNS TRIGGER LANGUAGE plpgsql
SET search_path=pg_catalog,public AS $store$
BEGIN
  NEW.kind_code := CASE
    WHEN NEW.kind = ANY(enum_range(NULL::public.op_event_kind)::TEXT[])
    THEN NEW.kind::public.op_event_kind
  END;
  NEW.from_ip := NULL;
  NEW.to_ip := NULL;
  IF NEW.kind_code IN ('ddns_confirmed','ddns_error','ddns_requested','ddns_timeout') THEN
    NEW.from_ip := public.op_ddns_event_ip(NEW.from_origin);
    NEW.to_ip := public.op_ddns_event_ip(NEW.to_origin);
    -- inet canonicalizes spelling. Keep only an unusual original spelling
    -- if its exact API value differs from the native address representation.
    IF host(NEW.from_ip) = NEW.from_origin THEN NEW.from_origin := ''; END IF;
    IF host(NEW.to_ip) = NEW.to_origin THEN NEW.to_origin := ''; END IF;
  END IF;
  IF NEW.kind_code IS NOT NULL THEN NEW.kind := ''; END IF;
  RETURN NEW;
END
$store$;
-- op:statement

CREATE TRIGGER op_events_encode_insert BEFORE INSERT ON public.op_events
FOR EACH ROW EXECUTE FUNCTION public.op_event_structure();
-- op:statement

-- Do not install an UPDATE trigger that would reinterpret already-normalized
-- values; run this one narrowly for the backfill and remove it.
CREATE TRIGGER op_events_encode_backfill BEFORE UPDATE ON public.op_events
FOR EACH ROW EXECUTE FUNCTION public.op_event_structure();
-- op:statement

CREATE TEMP TABLE op_events_v9_parity ON COMMIT DROP AS
SELECT id,kind,from_origin,to_origin FROM public.op_events;
-- op:statement

UPDATE public.op_events SET kind=kind;
-- op:statement
DROP TRIGGER op_events_encode_backfill ON public.op_events;
-- op:statement

DO $parity$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_temp.op_events_v9_parity old
    JOIN public.op_events e USING(id)
    WHERE (COALESCE(e.kind_code::TEXT,e.kind),
           COALESCE(NULLIF(e.from_origin,''),host(e.from_ip),''),
           COALESCE(NULLIF(e.to_origin,''),host(e.to_ip),''))
      IS DISTINCT FROM (old.kind,old.from_origin,old.to_origin)
  ) THEN
    RAISE EXCEPTION 'OriginPilot typed event migration did not preserve exact API values';
  END IF;
END
$parity$;
-- op:statement

UPDATE public.op_schema_version SET version=9 WHERE id=1;
