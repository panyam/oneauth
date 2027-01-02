# Next steps

Where each line of work left off. Work items live in GitHub issues; this file points at them.
Maintained by /checkpoint: one thread per branch, pruned when the branch merges.

## At a glance

- 2026-12-10: CI runs in `CI_MODE=local` on local-ci v0.5.0 (PR #605): local-ci-serve on this Mac runs `make ci` for pushes and new heads of main, and a fork's PR still runs on GitHub. Dashboard: http://localci:7317, pipeline: http://localci:7317/pipeline.
- Mission #592 (active, `mission_fapi2_message_signing`): pass the OIDF FAPI 2.0 Message Signing plan with signed requests and JARM. 2/2 tickets closed, nothing ready. The plan ran in Conformance run 53219647958 on 2027-01-01 at 3eeac38: 60 of 66 modules passed, 4 need review, 2 warn, and 0 are against known-gaps.yaml. Next: decide whether to close the mission.
- No open threads. v0.5.2 (2027-01-01) is the latest release, and all its release workflows passed.
- `gocurrent` is at v0.1.7 and v0.1.8 is out. `make release` refuses until `dagbump update oneauth` moves it.
- This run: dropped issue 627, closed by PR 628 and a green Conformance run.

## Across threads

- Token-slice candidates not filed: real logout tokens / ID-JAGs at the middleware (e2e), GORM rotation under real Postgres concurrency, a test on the server's own `/api/revoke`, the SDK on 403.
