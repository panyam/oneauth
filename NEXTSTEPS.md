# Next steps

Where each line of work left off. Work items live in GitHub issues; this file points at them.
Maintained by /checkpoint: one thread per branch, pruned when the branch merges.

## At a glance

- 2026-12-10: CI runs in `CI_MODE=local` on local-ci v0.5.0 (PR #605): local-ci-serve on this Mac runs `make ci` for pushes and new heads of main, and a fork's PR still runs on GitHub. Dashboard: http://localci:7317, pipeline: http://localci:7317/pipeline.
- Mission #592 (active, `mission_fapi2_message_signing`): pass the OIDF FAPI 2.0 Message Signing plan with signed requests and JARM. 1/2 tickets. Next ready: #338 (JAR, P1). The exercise ran on 2026-12-02 at 8aa7954 and works. 13 of its 66 modules pass, and the other 53 are `known-gaps.yaml` entries, 52 of them on #338. Every flow stops at PAR, so no JARM module has run yet. `make upoidf` was left running.
- No open threads on main. v0.3.29 (2026-12-06) was the first release on dagbump v0.3.1, and its GitHub release started the tag vulncheck, which passed.
- This run: merged PR 595 (Dependabot cross-spawn 7.1.2 in `tests/mcpauth/ts-fixture`, for alerts 228 to 230); dropped the pre-v0.3.29 `dagbump update` note, since `dsmigrate` is on v0.8.0.

## Across threads

- Token-slice candidates not filed: real logout tokens / ID-JAGs at the middleware (e2e), GORM rotation under real Postgres concurrency, a test on the server's own `/api/revoke`, the SDK on 403.
