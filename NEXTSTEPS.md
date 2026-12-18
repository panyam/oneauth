# Next steps

Where each line of work left off. Work items live in GitHub issues; this file points at them.
Maintained by /checkpoint: one thread per branch, pruned when the branch merges.

## At a glance

- 2026-12-10: CI runs in `CI_MODE=local` on local-ci v0.5.0 (PR #605): local-ci-serve on this Mac runs `make ci` for pushes and new heads of main, and a fork's PR still runs on GitHub. Dashboard: http://localci:7317, pipeline: http://localci:7317/pipeline.
- Mission #592 (active, `mission_fapi2_message_signing`): pass the OIDF FAPI 2.0 Message Signing plan with signed requests and JARM. 2/2 tickets closed, nothing ready. The exercise last ran on 2026-12-02 at 8aa7954, and several PRs have merged since, including #338 (JAR). Run it next to see whether JARM modules now reach past PAR, and either file what's left or close the mission.
- No open threads on main. v0.3.29 (2026-12-06) was the first release on dagbump v0.3.1, and its GitHub release started the tag vulncheck, which passed.
- This run: merged PR 618 (issue 617, `MintResourceToken` `WithIssuer`/`WithAudience`). Its follow-up #619 is `waiting` on chakra PR 574. Filed #620 (P2) for the flaky `TestRateLimit_LocalAuth_BlocksAfterBurst`. Released v0.4.7 with it and a dependency bump (mcpkit v0.8.35, dsmigrate v0.8.25 and others). chakra can now move to it.

## Across threads

- Token-slice candidates not filed: real logout tokens / ID-JAGs at the middleware (e2e), GORM rotation under real Postgres concurrency, a test on the server's own `/api/revoke`, the SDK on 403.
