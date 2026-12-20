# OriginPilot TimescaleDB-only runtime candidate (not released)

This is the one-time operator procedure for moving a build.52 installation to TimescaleDB-only runtime. The existing op_checks schema is preserved. The service does not include or invoke SQLite; the offline importer requires Python and psycopg.

## Runbook boundary

1. Stop every old/new app writer for the exact database and source data directory; no shared-service configuration changes. Verify target identity and role, TimescaleDB extension and integer-second op_checks hypertable. Do not provision an extension from the live application.
2. On the existing TS deployment keep the existing PostgreSQL database and its business rows intact. SQLite installation file still contains account hashes, settings, retired names and active session digests. Use the offline import, with no --monitor. Never re-run over version 8.
3. For former SQLite business stores, prepare the exact, empty build.52 Timescale schema in the new dedicated database (only a local fixture or explicitly approved target); import both read-only SQLite sources. The importer version-fences source/target and will not merge nonempty stores. The old files and existing key remain untouched. Verify source SQLite integrity, expected counts, exact typed values and every old semantic route; matching counts alone do not prove every field value. Do not run against production until application and importer are separately validated.
4. Use ORIGINPILOT_DATABASE_URL_FILE (protected secret file) or the existing explicit ORIGINPILOT_DATABASE_URL, never both. The data directory is still durable for master.key and instance.lock; this is not an embedded DB. Missing key on an initialized deployment must fail closed. Legacy DSN is not stored in PG, returned in responses, echoed by tooling, or submitted through the web.
5. OpenWrt continues to ship supported architectures and service-state LuCI only; procd must explicitly receive a protected remote URL-file path. Missing config must keep it stopped with safe actionable diagnostics. This deployment wiring and existing normal tests are not yet ported.

## Required validation

* Compile all application/test binaries with no SQLite/Any runtime features. Verify plain PG refusal before HTTP and schema writes, almost-empty old schema refusal before version change, valid TS fresh setup/protected argv, restart with persisted user/admin session, explicit logout, disabled user/password-change triggers, token issuance and feature switch races.
* Load both importer inputs with known binary digests, Argon2 PHC, non-ASCII CSV/SQL text, edge DDNS and origin history, ciphertext/admin ownership, ports, outbox and retained events. Assert bidirectional exact typed set/column parity, existing secret consumer decryption, sequence max+1, count parity, explicit conflict/rollback and target ownership/DB identity. Retain existing provider application controls against real contract mocks.
* Measure fresh connection and instance restart, concurrent normal API login/session/probe writes/report and dashboard p95. Hot storage [rejected](https://github.com/HSOS6Miyabi/OriginPilot/pull/8) stays intact; positive fixture proof must demonstrate not merely assume unchanged performance. Native proof and release authorization are separate.
