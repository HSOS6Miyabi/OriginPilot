-- Requires the locked preflight in db::migrate; v1-v9 historical DDL remains intact.
-- Same hypertable, dimension, column order, flags semantics and index keys.
ALTER TABLE public.op_checks
    ALTER COLUMN ok TYPE SMALLINT,
    ALTER COLUMN eligible TYPE SMALLINT,
    ALTER COLUMN latency TYPE INTEGER,
    ALTER COLUMN status_code TYPE SMALLINT,
    ADD CONSTRAINT op_checks_latency_range CHECK (latency BETWEEN 0 AND 2147483647),
    ADD CONSTRAINT op_checks_status_range CHECK (status_code BETWEEN 0 AND 999)
-- op:statement
CREATE VIEW public.op_checks_readable WITH (security_invoker=true) AS
SELECT site_id, origin_id, ts, ok=1 AS ok, eligible=1 AS eligible,
       latency, status_code, detail
FROM public.op_checks
