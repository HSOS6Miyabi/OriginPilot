# Unrecognized persisted provider: containment, not reinterpretation

As of the official source and release history checked on 2026-12-21, a non-shallow
mirror contained 164 commits reachable from 31 official branches and 32 tags.
Searching whole trees for standalone matched only old standalone SQLite text in
ops/postgres/README.md and a DDL comment in src/db.rs. The historical provider
enums and frontend selectors did not define a standalone provider. Official
v0.5.2-build.110 (798c11d8), .105 (2ae24e31) and .127 (6d41ae18)
do not accept it. No official .126 tag or release exists. The old offline
importer (e534e03) copies config TEXT exactly and checks counts; it can carry an
already unknown string, but does not establish its origin or meaning.

This recovery candidate deliberately does not translate standalone (or any
unknown provider) into an existing vendor, mode, or credential format. Each
owner's overview lists valid records and a separate minimal diagnostic for
unreadable owned records. Those records retain original config, sealed credential,
resource key, owner, runtime and history; startup/account runtime resets and the
cached scheduler skip them. Existing known records operate normally and owner
scope remains enforced. No external provider operation is launched for an
unknown record. Existing writer identity/overlap protection remains strict;
an unreadable prior configuration is not treated as proof of DNS absence or
non-overlap. Owner-scoped historical reporting retains stored rows.

Diagnostics expose only the owner's site identifier, display name (bounded),
restricted provider token, and fixed reason code, never raw config or sealed
credentials. No automatic edit/rebind/delete is offered. A future explicit
correction requires verified real meaning and normal authorization, not guesses.
No schema migration or production data write is part of this candidate.

The regression tests cover native owner isolation and normal scheduling,
original values retained, offline import of a synthetic unknown provider and
real service overview across restart, and Chromium 320/390/1440 diagnostics.
Actual combined CI is required before production use.

## Explicit standalone monitoring

The standalone type is a newly defined single-origin monitor contract, not an inferred alias for any cloud provider or proof of an earlier implementation. Only monitor/direct, exactly one ordinary validated origin with its existing UUID, no cloud credentials or DNS/group binding, and no pending write intent are admitted. Other malformed or unknown configurations remain isolated. The existing ordinary owner-aware health checks run without using the sealed legacy column or calling a provider adapter. Automatic and simulated switching, cloud discovery and verification are not available. Existing provider origin-count and DNS ownership rules remain unchanged.

Reading and scheduled monitoring do not rewrite the config, resource identity, ownership, or sealed legacy envelope. Normal health state and history are updated as with other monitored sites. Pause and enable modify only the enabled property (JSON formatting may change), preserving unknown extension values; explicit typed configuration edits are refused if unrecognized historical keys would be lost. No database migration or historical provider remapping is performed.
