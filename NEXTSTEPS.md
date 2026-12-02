# Next steps

Where each line of work left off. Work items live in GitHub issues; this file points at them.
Maintained by /checkpoint: one thread per branch, pruned when the branch merges.

## At a glance

- Mission #592 (active, `mission_fapi2_message_signing`): pass the OIDF FAPI 2.0 Message Signing plan with signed requests and JARM. 1/2 tickets. Next ready: #338 (JAR, P1). The exercise ran on 2026-12-02 at 8aa7954 and works. 13 of its 66 modules pass, and the other 53 are `known-gaps.yaml` entries, 52 of them on #338. Every flow stops at PAR, so no JARM module has run yet. `make upoidf` was left running.
- No open threads on main. `make release V=vX` runs dagbump v0.3.1 (PR 591). It warms the proxy one module at a time, then creates the GitHub release, which starts the tag vulncheck. The next release is the first live run of that trigger.
- Before v0.3.29, run `dagbump update` for oneauth. `cmd/oneauth-server` and `stores/gae` require goapplib's `dsmigrate` v0.7.45, v0.7.49 is out, and `dagbump release` refuses while a dependency lags.
- This run: dropped exercise/fapi2-message-signing (PR 594 merged, closing #593).

## Across threads

- Token-slice candidates not filed: real logout tokens / ID-JAGs at the middleware (e2e), GORM rotation under real Postgres concurrency, a test on the server's own `/api/revoke`, the SDK on 403.
