# OriginPilot event-driven refresh acceptance (candidate)

Scope: replace browser five-second dashboard refresh and the 60-second site schedule cache re-read. Do not change configured health-probe, DDNS, report, retention or SMTP retry deadlines. Do not change storage layout or add a compatibility fallback. Use disposable TimescaleDB and synthetic accounts only.

## Browser and API

- The server sends scoped invalidation, not samples, owner names, secret settings, session tokens or aggregate data. Dashboard/report reads keep their existing authorization, scopes and responses.
- Subscribe and then establish the initial displayed state. Commit one synthetic update during that boundary; the final display contains it exactly once. Two owners of separate sites never receive each other's invalidations or data. A global change may cause an explicitly intended invalidation; verify the cases and coalescing.
- Leave two sessions open for at least 15s in a quiet fixture. After startup, no periodic dashboard/report requests should occur; the connection can send transport-only keepalive. One update makes the active tab issue a bounded refresh. A burst during a modal/edit defers and then refreshes once; no lost invalidation, UI focus or editor contents.
- Close tab, change account, log out, disable the account and let a short fixture session expire in separate cases. Assert prompt cleanup, no further invalidations, and one full revalidation after reconnect. Never hold the account read guard for the lifetime of the stream.
- Drop the network, restore it, and commit while disconnected: reconnect obtains a fresh snapshot, without HTTP polling fallback, and memory/subscriber counts settle to baseline. For a deliberately slow client the queue is bounded; a missed generation requests a fresh state rather than allowing unbounded buffering.
- Test actual browser with existing reverse proxy buffering policy in an isolated fixture. Match real HTML authentication/refresh entry points. Do not treat a test-only listener or mocked browser pulse as native proof.

## Site scheduler

- Initial LISTEN before first snapshot, then commit-coupled invalidation. Forced listener disconnect invalidates the current snapshot and a fresh subscription can reload the missed commits. Coalesce multiple signals; do not rely on a volatile application callback emitted after a SQL transaction has already committed.
- Exercise create/modify/enable/disable/delete/ownership-change and runtime state changes the worker clock actually needs. Deliberately cancel an app-side caller after DB commit and check that the notification was still observed. A rolled-back change produces neither schedule change nor browser invalidation.
- Sample idle SQL after initialization long enough to cross the former 60s refresh; confirm no full schedule scan in steady state, as distinct from real scheduled probes and due retries.
- Generate overlapping real synthetic health cycles and account operations; assert stable per-site due times, no double launch, no cross-owner effects, and no unbounded DB listeners. Verify listening failure is observable and stale state does not continue authorizing work; only resubscribe/reload on transport recovery.
- Compare scalar schedules and real probe start intervals against the release baseline; if transactional invalidation adds material hot write latency, use the baseline and note why. No benchmark or production execution is claimed by this document.
