# TimescaleDB cutover for probe history

TimescaleDB is mandatory for the PostgreSQL connection mode; standalone SQLite is unchanged. The application does not install the extension. Stage the logical-key-retention binary, stop all old writers, then perform the explicit conversion below before starting it. Old physical-tuple retention must never run on a hypertable.

Only `public.op_checks` is a candidate for conversion. Its version 7 layout uses epoch seconds and a primary key over `(site_id, origin_id, ts)`. The script uses one-day chunks and retains the existing indexes. Event history, site settings, and write paths for other entities stay on ordinary tables. The per-site report already supplies a direct inclusive time range, enabling chunk exclusion. OriginPilot's existing retention continues to enforce the configured cutoff and bounded batch size; the script does not enable a second retention or compression policy.

For a scheduled change, verify the target database and extension version (2.13+ API), schema, table ownership, counts and available disk space. Inspect existing data volume and arrange a maintenance window: conversion of a populated table can hold locks for an extended period. Pause all writers including the retention worker; run this script once as the table owner with `psql -X -v ON_ERROR_STOP=1 -f ops/postgres/timescale-op-checks.sql`. A lock timeout should stop the change rather than retry it automatically. Verify table type, rows, indexes, insert deduplication, a sample report and the retention plan before resuming. This document does not authorize running it on a live database.

### Required for network database mode

OriginPilot accepts PostgreSQL connection URLs only for a database in which
the administrator has installed TimescaleDB. Plain PostgreSQL is rejected
before OriginPilot runs its schema migrations. Standalone SQLite is unchanged.

Fresh TimescaleDB databases create an empty `op_checks` hypertable during
bootstrap, in the same transaction as schema creation. Existing ordinary
`op_checks` tables are rejected, even if empty: stop all writers and execute
the operator conversion script before starting the new binary. Startup does
not migrate populated tables. The site, event, ownership and notification
tables remain ordinary PostgreSQL tables.

Do not start a previous binary that deletes probe rows by unqualified tuple
ID after conversion. Restore to a regular table first if reverting to such
a binary. Verify the exact row counts, report range, and clean startup before
bringing writers back.

### Version 9 typed PostgreSQL storage

Requires PostgreSQL 15+ with the supported TimescaleDB extension already
installed in this database. Fresh databases initialize the typed schema;
an existing version 7 database is not rewritten at application startup.
Back up or plan the maintenance window according to site policy. Check free
space for both hypertables and the WAL generated while rewriting history.
Stop **all** OriginPilot API, probe, cleanup and notification writers.
For a version 7 database already using the required Timescale hypertable,
run both migrations in one transaction as the database object owner:

```sh
psql -X --single-transaction --set=ON_ERROR_STOP=1 --dbname=<dedicated-db> \
  --file=src/migrations/008_probe_storage_pg.sql \
  --file=src/migrations/009_event_storage_pg.sql
```

For a version 8 database, run only migration 009. A pre-Timescale version 7
database first needs the conversion documented above. Do not run these
on a different project's database. An invalid range, foreign object
dependency, timeout, or row parity mismatch rolls the migration back.
Do not start an older writer after this storage change.

`op_checks` stores a compact series ID (the origin ID is scoped by site),
native boolean flags, integer latency and a small integer status code;
the zero transport status remains unchanged. Old short diagnostics can share a dictionary. New byte-exact dependency-free HTTP text uses a small template code and its original numeric status; other new diagnostics stay verbatim without an extra hot dictionary write. Stable event kinds store SMALLINT IDs from a fixed catalogue; unknown
historical event kinds keep their exact text. Only pure DDNS event addresses
are stored as host INET; CNAMEs, origin identifiers and other polymorphic
values are not parsed as IPs. DDNS IP spellings that would change the
external representation are retained for exact readback.

Navicat and read-only roles may use `public.op_checks_readable` and
`public.op_events_readable`; the views are non-updatable and use invoker
permissions, so grant only to roles that already may read their underlying
columns. Prefer a bounded time predicate on `ts`. No credentials, encrypted
site payload, or outbox body are included. The application API does not
change its response keys or owner visibility.
