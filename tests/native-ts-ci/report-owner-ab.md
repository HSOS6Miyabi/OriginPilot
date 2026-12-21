# OriginPilot test-only owner/report metadata A/B (frozen planning artifact)

Official base: main 29a8b44c7d7449478930d9930d276d9e41f773b9
Tree: b6e809062f7d1ef6acc77c35771759ad097310b7
Candidate source identity: c27cbe715a5eec3081cb494024186492c79db19c

This is a source-only independent fixture, not a product patch. It has not
been compiled or executed against native PostgreSQL. Do not copy it into
the product, published main or existing checkout. No service, database
or external endpoint is contacted by this preparation.

Intended native non-publishing run, only after separate approval: use a
new disposable checkout of the exact official tree and a single isolated
TimescaleDB service (the existing native test CI image/version)
with pg_stat_statements in shared_preload_libraries. No production data,
credentials, external provider/DNS, SMTP or network service. Use the
existing explicit OP_TS_TEST_CONTROL_URL disposable control environment
and ORIGINPILOT_DISPOSABLE_CI=1; test_db() creates an op_test_ database,
the fixture asserts its prefix. Destroy the dedicated service afterwards;
do not run cleanup SQL against any pre-existing database.

Only in that scratch checkout append the two fixture files to src/db.rs
or include them under cfg(test); run one exact ignored test per newly
started process using the official pinned Rust Linux release profile:

  cargo test --release --locked db::report_owner_metadata_ab -- --ignored --exact --nocapture --test-threads=1

First process ORIGINPILOT_DISABLE_FEATURES empty, REPORT_OWNER_EXPECT_PUBLIC=1;
second ORIGINPILOT_DISABLE_FEATURES=public_monitor, REPORT_OWNER_EXPECT_PUBLIC=0.
Do not run the entire ignored test set. Both modes have independent fixture DBs.
Require both process actual success and the final REPORT_OWNER_AB_PASS marker.

A uses actual original owner() and report_between(), B copies the exact
frozen report_between body while replacing only the owner+metadata read by
one owner-filtered PK join. No altered historical query or permissions.
The scope is an authorized synthetic admin owner only. Four cases: regular
multi-origin, strict single-homepage standalone with two physical-observation
display mirrors, unknown historical config retained for ordinary reporting,
and empty. Fixed 1h/24h/90d sample ranges, both exact time boundaries,
same-second events, >30 failures, sparse older chunks; full Report JSON
equivalence, count and ordered tie assertions, explicit public/origin stream,
unknown whole-site and source table row-count retention.

Each mode warms identical fixed requests then ABBA+BAAB exact four reader
workers, 120 measured requests/arm, timer is real Rust owner+DB report
(not HTTP or whole product). Unmeasured full JSON comparison uses fixed oracle.
PGSTAT snapshots scoped to the newly created database, no global reset or
raw SQL output, category counts required A5 vs B4 per report, per category
rows/exec/blocks/WAL and each arm p50/p95/p99. Reads can create hint-bit WAL;
record actual counters, do not assume zero. Compare distributions and cost,
not just query count; no new index/DDL in product, don't adopt if regression
or meaningful benefit cannot be demonstrated. Native execution remains
required; this preparation does not prove performance.