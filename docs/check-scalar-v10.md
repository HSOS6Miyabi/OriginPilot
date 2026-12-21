# Narrow probe scalars, v10 candidate

This proposed migration narrows only the four probe scalar columns. It does not
change TimescaleDB's epoch-second partition key, any site/origin identity, primary
key, index keys, event content, detail text, retention, or notification semantics.

| Column | Old | Candidate | Meaning |
| --- | --- | --- | --- |
| ok / eligible | BIGINT | SMALLINT each | Independent 0/1; both true remains legal historical data |
| latency | BIGINT | INTEGER | 0–2147483647 milliseconds |
| status_code | BIGINT | SMALLINT | Real HTTP status or existing zero sentinel, range 0–999 |
| ts | BIGINT | unchanged | Epoch seconds and daily chunk dimension |

The raw integer values are not reinterpreted as new error IDs. API JSON and
report aggregate widths are preserved; history details and unknown text remain
byte-for-byte. The ordinary non-materialized `op_checks_readable` view exposes
boolean names for manual queries, with invoker permissions and no new grants.

The schema upgrade is a rewrite of the existing uncompressed hypertable and its
affected indexes, not an online no-lock operation. The preflight takes a bounded
exclusive lock and validates the entire historical range before changing types.
Compression-enabled storage or compressed chunks are rejected for explicit
operator review, not decompressed or rearranged automatically. Invalid legacy
values, unavailable locks, unsupported dependent storage/dependencies, or DDL
errors leave the transaction and schema version unchanged. Do not activate this
candidate on a real database until its actual range, storage shape, available
space and maintenance window are verified. There is no claimed bound on real
rewrite time or disk usage from the synthetic fixture.

The old offline importer still requires the existing v7 target and imports to
v8. It validates probe values rather than coercing them; the normal stopped
installation subsequently migrates through v9 to v10. It does not write the
source file or re-enroll an already imported instance.

Candidate gates: exact fresh v10 and seeded v9 upgrade, rollback on invalid
history/lock/unsupported compression, preserved rows/chunks/index definitions
and permissions, restart and duplicate-key semantics, API and transaction
rollback, and balanced real Rust four-writer/two-reader native measurements
against unchanged a9efecfe. This retest branch is isolated and is not a release or merge candidate. The earlier isolated scalar-only fixture #25 is
supporting evidence, not a product/performance approval. Actual candidate
native results and production preflight are pending.
