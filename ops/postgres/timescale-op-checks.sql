-- DBA only, PostgreSQL with TimescaleDB already installed. Keep writers stopped.
-- Apply the application full-key probe pruning change before restarting writers.
-- Take a row-count baseline and assess disk/lock duration before running this.
-- Epoch units are seconds; tables containing business events are not converted.
BEGIN;
SET LOCAL lock_timeout = '5s';
LOCK TABLE public.op_sites IN SHARE ROW EXCLUSIVE MODE;
SELECT create_hypertable(
    'public.op_checks'::regclass,
    by_range('ts', 86400::bigint),
    if_not_exists => TRUE,
    migrate_data => TRUE,
    create_default_indexes => FALSE
);
COMMIT;
