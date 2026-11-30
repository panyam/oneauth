# Next steps

Where each line of work left off. Work items live in GitHub issues; this file points at them.
Maintained by /checkpoint: one thread per branch, pruned when the branch merges.

## At a glance

- No mission is active (#409 closed 2026-11-22), and #543 has nothing ready. The next pick goes through `retriage`. No P0 or P1 is open.
- No open threads on main. Releases go through `make release V=vX`, which runs dagbump v0.2.0 (PR 586). v0.3.27 shipped that way on 2026-11-30. #588 is waiting on proxy.golang.org: `cmd/demo-hostapp@v0.3.27` has a cached failed fetch. Once it serves, re-run the tag vulncheck (run 46508273260), run `make verify-install V=v0.3.27`, and close #588.
- #579 tracks the Windows-only flake in the FS store's admin contract tests. It hit PR 586 too and passed on re-run.
- This run: PR 586 merged (closes #583). panyam/devloop#34 was fixed in dagbump v0.2.0.

## Across threads

- Token-slice candidates not filed: real logout tokens / ID-JAGs at the middleware (e2e), GORM rotation under real Postgres concurrency, a test on the server's own `/api/revoke`, the SDK on 403.
