# Test-only nonpublishing OriginPilot acceptance runner

Run only from a new disposable checkout of the exact mandatory+checks-first
source overlay (db SHA 9a8b7aef...) under a GitHub non-main pull_request or
workflow_dispatch event. The approved release overlay is unchanged. The
known candidate workflow pins its Timescale service to 2.29.1-pg18 image
digest 373eb0fee9c0f8e0b4b0d4e74c7d0dd463dce05de6b49982701c4b540e94cba0
and the publish job requires main and non-PR. This runner is intended for
a separate nonpublishing job, no releases, repository secrets, registry push
or write tokens. The existing workflow container's single hostname postgres
is insufficient: this job needs two distinct disposable loopback forwarded
services visible to the runner/its Rust OCI container. Do not weaken address
guards or use production. The app smoke SQL fixture insists on loopback.

Provide distinct PostgreSQL 18 services with runtime-verified exact minors:
1) the exact existing pinned TimescaleDB 2.29.1 service (PG18.4; shared-preload Timescale);
2) separate plain PostgreSQL 18.6 official image with expected independent
   verified digest, no available Timescale extension, not merely a different
   database on the Timescale service. This runner does not provision/stage
   either service. Use process-scoped throwaway credentials only and no
   privileged credentials outside these temporary containers. Bind advertised
   ports to 127.0.0.1. Run the release-profile Cargo test with the pinned,
   approved production-like Linux toolchain and compatible locked crates.

Set ORIGINPILOT_DISPOSABLE_CI=1, OP_TEST_TS_ADMIN_URL and
OP_TEST_PLAIN_ADMIN_URL to the two distinct loopback /postgres connections with
percent-encoded credentials, and OP_TEST_TS_DATA_DIRECTORY and
OP_TEST_PLAIN_DATA_DIRECTORY to their respective exact server data_directory.
The CI event/ref is taken from GitHub's environment, not fabricated. Run:

    python3 /path/to/test-fixture/native-app-ci.py

Provisioning uses CREATE DATABASE only for new fixture DBs; drops only DBs
created successfully by this runner. The script temporarily appends the
ignored fixture in this disposable checkout, then restores original bytes.
It runs explicit ignored positive/negative/bootstrap/conversion checks,
application retention concurrent report and real Rust 8-site cold-one/
cold-split with atomic duplicate-event rollback; it checks exactly one test
per selector. No external providers, SMTP or app server exposed.

The package passed only Python syntax and frozen source checks. It has not run
against native Cargo/TS and makes no source, workflow or repo change itself.
