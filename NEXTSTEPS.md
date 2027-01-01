# Next steps

Where each line of work left off. Work items live in GitHub issues; this file points at them.
Maintained by /checkpoint: one thread per branch, pruned when the branch merges.

## At a glance

- 2026-12-10: CI runs in `CI_MODE=local` on local-ci v0.5.0 (PR #605): local-ci-serve on this Mac runs `make ci` for pushes and new heads of main, and a fork's PR still runs on GitHub. Dashboard: http://localci:7317, pipeline: http://localci:7317/pipeline.
- Mission #592 (active, `mission_fapi2_message_signing`): pass the OIDF FAPI 2.0 Message Signing plan with signed requests and JARM. 2/2 tickets closed, nothing ready. The exercise last ran on 2026-12-02 at 8aa7954, and several PRs have merged since, including #338 (JAR). Run it next to see whether JARM modules now reach past PAR, and either file what's left or close the mission.
- No open threads. Issue 627 (release conformance failing on v0.5.0) is fixed by PR 628. Conformance run 53219647958 on main closes the issue if every suite passes. If it fails, start from its `conformance` artifact.
- This run: merged PR 628 and pushed panyam/mcpconformance f5a7b3f, which it pins. Dropped the notes on #617, #619, #620 and v0.3.29, all done.

## Across threads

- Token-slice candidates not filed: real logout tokens / ID-JAGs at the middleware (e2e), GORM rotation under real Postgres concurrency, a test on the server's own `/api/revoke`, the SDK on 403.
