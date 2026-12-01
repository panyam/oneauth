# Next steps

Where each line of work left off. Work items live in GitHub issues; this file points at them.
Maintained by /checkpoint: one thread per branch, pruned when the branch merges.

## At a glance

- No mission is active (#409 closed 2026-11-22), and #543 has nothing ready. The next pick goes through `retriage`. No P0 or P1 is open.
- No open threads on main. Releases go through `make release V=vX`, which runs dagbump v0.2.0 (PR 586). v0.3.27 and v0.3.28 shipped that way on 2026-11-30, and both install.
- Not filed yet: a devloop issue to warm the proxy one module at a time in dagbump's `waitProxy`, then start the tag vulncheck on the release event here. Two releases in a row had a module stuck on a cached failed fetch.
- #563 looks stale: its trigger (a release carrying PR 561) fired at v0.3.20, and the rest belongs to goapplib and agni.
- This run: PR 590 merged (closes #579 and #570). The Windows FS replace-while-listing case is issue 589 (P3).

## Across threads

- Token-slice candidates not filed: real logout tokens / ID-JAGs at the middleware (e2e), GORM rotation under real Postgres concurrency, a test on the server's own `/api/revoke`, the SDK on 403.
