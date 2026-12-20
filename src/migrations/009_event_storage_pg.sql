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
END;
$migration$;
-- op:statement
CREATE TABLE public.op_event_kind_catalog (
  id SMALLINT PRIMARY KEY CHECK (id>0),
  name TEXT COLLATE "C" NOT NULL UNIQUE
);
-- op:statement
-- Existing IDs are stable. Assign new IDs here rather than reordering them.
INSERT INTO public.op_event_kind_catalog(id,name) VALUES
  (1,'all_down'),
  (2,'cloud_error'),
  (3,'cloud_observed'),
  (4,'origin_down'),
  (5,'origin_suppressed'),
  (6,'origin_unknown'),
  (7,'origin_up'),
  (8,'public_down'),
  (9,'public_up'),
  (10,'switch_accepted'),
  (11,'switch_confirmed'),
  (12,'switch_deferred'),
  (13,'switch_error'),
  (14,'switch_requested'),
  (15,'switch_simulated'),
  (16,'switch_timeout'),
  (17,'ddns_confirmed'),
  (18,'ddns_error'),
  (19,'ddns_requested'),
  (20,'ddns_timeout');
-- op:statement
ALTER TABLE public.op_events
  ADD COLUMN kind_code SMALLINT REFERENCES public.op_event_kind_catalog(id),
  ADD COLUMN from_ip INET,
  ADD COLUMN to_ip INET,
  ADD CONSTRAINT op_event_kind_store_once CHECK (kind_code IS NULL OR kind=''),
  ADD CONSTRAINT op_event_from_host CHECK (from_ip IS NULL OR masklen(from_ip)=CASE family(from_ip) WHEN 4 THEN 32 ELSE 128 END),
  ADD CONSTRAINT op_event_to_host CHECK (to_ip IS NULL OR masklen(to_ip)=CASE family(to_ip) WHEN 4 THEN 32 ELSE 128 END);
-- op:statement
-- Event origin fields are not universally IPs. Only known DDNS event kinds
-- pass through this parser, and only full IPv4 or IPv6 host literals qualify.
CREATE FUNCTION public.op_ddns_event_ip(value TEXT) RETURNS INET
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $ip$
BEGIN
  IF value ~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$' OR
     (strpos(value, ':')>0 AND value ~ '^[0-9a-fA-F:.]+$') THEN
    RETURN value::INET;
  END IF;
  RETURN NULL;
EXCEPTION WHEN invalid_text_representation THEN
  RETURN NULL;
END;
$ip$;
-- op:statement
CREATE FUNCTION public.op_event_structure() RETURNS TRIGGER LANGUAGE plpgsql
SET search_path=pg_catalog,public AS $store$
BEGIN
  SELECT k.id INTO NEW.kind_code FROM public.op_event_kind_catalog k
  WHERE k.name=NEW.kind COLLATE "C";
  NEW.from_ip := NULL;
  NEW.to_ip := NULL;
  IF NEW.kind IN ('ddns_confirmed','ddns_error','ddns_requested','ddns_timeout') THEN
    NEW.from_ip := public.op_ddns_event_ip(NEW.from_origin);
    NEW.to_ip := public.op_ddns_event_ip(NEW.to_origin);
    -- inet canonicalizes spelling. Keep the original only when the API would change.
    IF host(NEW.from_ip) = NEW.from_origin THEN NEW.from_origin := ''; END IF;
    IF host(NEW.to_ip) = NEW.to_origin THEN NEW.to_origin := ''; END IF;
  END IF;
  IF NEW.kind_code IS NOT NULL THEN NEW.kind := ''; END IF;
  RETURN NEW;
END;
$store$;
-- op:statement
CREATE TRIGGER op_events_encode_insert BEFORE INSERT ON public.op_events
FOR EACH ROW EXECUTE FUNCTION public.op_event_structure();
-- op:statement
-- An UPDATE trigger would reinterpret normalized values. Backfill only once.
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
    LEFT JOIN public.op_event_kind_catalog k ON k.id=e.kind_code
    WHERE (COALESCE(k.name,e.kind),
           COALESCE(NULLIF(e.from_origin,''),host(e.from_ip),''),
           COALESCE(NULLIF(e.to_origin,''),host(e.to_ip),''))
      IS DISTINCT FROM (old.kind,old.from_origin,old.to_origin)
  ) THEN
    RAISE EXCEPTION 'OriginPilot typed event migration did not preserve exact API values';
  END IF;
END;
$parity$;
-- op:statement
-- The invoker must already have permission to read the underlying columns.
-- An ordinary join view is intrinsically read-only and keeps predicates pushable.
CREATE VIEW public.op_checks_readable WITH (security_invoker=true) AS
SELECT s.site_id,s.origin_id,c.ts,
       CASE WHEN c.ts BETWEEN -62135596800 AND 253402300799
            THEN to_timestamp(c.ts::DOUBLE PRECISION) END AS checked_at,
       c.ok,c.eligible,c.latency AS latency_ms,c.status_code,
       COALESCE(public.op_probe_http_detail(c.status_code::BIGINT,c.ok,c.eligible,c.diagnostic_template),d.value,c.diagnostic_raw) AS detail
FROM public.op_checks c
JOIN public.op_probe_series s ON s.id=c.series_id
LEFT JOIN public.op_probe_diagnostic d ON d.id=c.diagnostic_id;
-- op:statement
CREATE VIEW public.op_events_readable WITH (security_invoker=true) AS
SELECT e.id,e.site_id,e.ts,
       CASE WHEN e.ts BETWEEN -62135596800 AND 253402300799
            THEN to_timestamp(e.ts::DOUBLE PRECISION) END AS occurred_at,
       COALESCE(k.name,e.kind) AS kind,e.message,
       COALESCE(NULLIF(e.from_origin,''),host(e.from_ip),'') AS from_origin,
       COALESCE(NULLIF(e.to_origin,''),host(e.to_ip),'') AS to_origin,
       e.from_ip,e.to_ip,e.request_id
FROM public.op_events e LEFT JOIN public.op_event_kind_catalog k ON k.id=e.kind_code;
-- op:statement
REVOKE ALL ON public.op_checks_readable, public.op_events_readable FROM PUBLIC;
-- op:statement
UPDATE public.op_schema_version SET version=9 WHERE id=1;
