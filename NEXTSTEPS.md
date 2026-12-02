# Next steps

Where each line of work left off. Work items live in GitHub issues; this file points at them.
Maintained by /checkpoint: one thread per branch, pruned when the branch merges.

## At a glance

- No mission is active (#409 closed 2026-11-22), and #543 has nothing ready. The next pick goes through `retriage`. No P0 or P1 is open.
- No open threads on main. `make release V=vX` runs dagbump v0.3.1 (PR 591). It warms the proxy one module at a time, then creates the GitHub release, which starts the tag vulncheck. The next release is the first live run of that trigger.
- Before v0.3.29, run `dagbump update` for oneauth. `cmd/oneauth-server` and `stores/gae` require goapplib's `dsmigrate` v0.7.45, v0.7.49 is out, and `dagbump release` refuses while a dependency lags.
- This run: PR 591 merged (panyam/devloop#47 shipped in dagbump v0.3.1). PR 590 merged earlier (closes #579 and #570), and issue 589 (P3) tracks the Windows replace-while-listing case.

## Across threads

- Token-slice candidates not filed: real logout tokens / ID-JAGs at the middleware (e2e), GORM rotation under real Postgres concurrency, a test on the server's own `/api/revoke`, the SDK on 403.
