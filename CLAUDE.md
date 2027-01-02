# CLAUDE.md — OneAuth

Go authentication library: unified local/OAuth auth, multi-tenant JWT, federated resource-server auth, and outbound credentials for calling third-party APIs. See [README.md](README.md).

## Where things are

Each package has a `SUMMARY.md`. Subsystem gotchas live in a `CLAUDE.md` beside the code, which loads when a session works there:

| Package | What | Gotchas |
|---|---|---|
| `core/` | Foundation types, store interfaces, scopes, RFC 9396 `AuthorizationDetail` | |
| `keys/` | Key storage, JWKS, `EncryptedKeyStorage`, `Sealer`, KidStore | [keys/CLAUDE.md](keys/CLAUDE.md) |
| `admin/` | AdminAuth, AppRegistrar, DCR (RFC 7591), MintResourceToken | |
| `apiauth/` | Token endpoint, authorize, DPoP, OIDC, introspection, revocation; standards table | [apiauth/CLAUDE.md](apiauth/CLAUDE.md) |
| `localauth/` / `httpauth/` | Signup/login/reset; middleware, CSRF, sessions | [localauth](localauth/CLAUDE.md), [httpauth](httpauth/CLAUDE.md) |
| `client/` | SDK (`AuthClient`, browser login, discovery) | [client/CLAUDE.md](client/CLAUDE.md) |
| `oauth2/` | GitHub/Google sign-in; `oauth2/oidc` signs in through any OIDC issuer (own go.mod; only `oidc` imports root) | |
| `outbound/` | Token sources for third-party APIs (GitHub App, stored user tokens, static secrets, Entra ID) | [outbound/CLAUDE.md](outbound/CLAUDE.md) |
| `stores/` | FS, GORM, GAE backends | [stores/CLAUDE.md](stores/CLAUDE.md) |
| `*test/` | Shared contract suites; every backend runs `RunAll(t, factory)` | |
| `sshkeys/` | Ed25519 SSH keypairs (own go.mod) | |
| `cmd/oneauth-server/` | Config-driven reference server (#194) | [cmd/oneauth-server/CLAUDE.md](cmd/oneauth-server/CLAUDE.md) |
| `cmd/oneauth/` | Cobra client CLI (`oneauth token ...`) | |
| `tests/keycloak/`, `tests/oidf-conformance/` | Keycloak interop, OIDF FAPI 2.0 harness | [keycloak](tests/keycloak/CLAUDE.md), [oidf](tests/oidf-conformance/CLAUDE.md) |
| `tests/mcpauth/` | MCP server-auth conformance through the Go SDK, mcpkit and the TS SDK | [mcpauth](tests/mcpauth/CLAUDE.md) |
| `tests/oauch/` | OAuch security analysis, driven through its dashboard with playwright-go | [oauch](tests/oauch/CLAUDE.md) |
| `docs/site/` | Docsite | [docs/site/CLAUDE.md](docs/site/CLAUDE.md) |
| `examples/` | 10 progressive examples with demokit | [examples/README.md](examples/README.md) |

Go workspace with sub-modules for heavy backends (`go.work`). On main, each published `go.mod` replaces its oneauth siblings with this checkout, so `GOWORK=off` builds the checkout too. Release tags carry no replaces, so every command is `go install`-able at a tag. Consumer guide: [docs/MIGRATION.md](docs/MIGRATION.md).

## Build & test

```bash
make test          # Unit tests
make e2e           # E2E tests (in-process)
make testkcl       # Keycloak + RAR interop (auto-starts Docker)
make testoidf      # OIDF FAPI 2.0 + Basic OP plans
make conformance   # every suite in conformance/suites.yaml, one line each (SUITE=x for one)
make testpg / testds  # GORM on Postgres, GAE on the Datastore emulator
make up-all / down-all / ps-all  # every test service (docker-compose.yml + OIDF harness)
make testgh        # outbound against real GitHub (never in CI; see outbound/CLAUDE.md)
make testall       # Everything + report
make fmt / fmtcheck / vulncheck
make release V=vX.Y.Z  # dagbump tags, pushes and publishes; then make verify-install
make ci            # what CI runs; make ci-<group> runs one job's share
make hooks         # local-ci pre-push hook (make prepush, or make ci when CI_MODE is local)
```

CI lives in `scripts/ci.sh` (panyam/ci-actions local-ci, pinned in `scripts/local-ci`). Each `ci.yml` job sets up tools and runs one `make ci-<group>`. A new CI command goes in `scripts/ci.sh`, since `scripts/local-ci check-workflows` fails on any other `run:` step. Release-only workflows, and `scans.yml` (gitleaks and ZAP, which `make ci` leaves out), start with `# local-ci: github-only`. To rerun a failed `ci/local`, run `./scripts/local-ci local-ci` in a clean checkout at the PR's head. It reposts the status and the report.

## Architecture decisions

- **Client library, not a proxy.** `cmd/oneauth-server/` is a reference deployment, not the product.
- **gRPC-shape interfaces**: `MethodName(ctx, *XRequest) (*XResponse, error)` for every transport-agnostic interface. HTTP handlers are thin wrappers (#110, #175).
- **Storage-agnostic, composed interfaces.** Each impl takes only the deps it needs, with no god objects.
- **Grouped hooks**: `TokenHooks`, `AuthHooks`, `ClientHooks`, `SecurityHooks` (`apiauth/hooks.go`).
- **`Mount*` helpers** for any feature mounting more than one route (`MountASMetadata`, `MountDeviceFlow`, `MountAuthorize`). The helper owns routes and handlers, and callers pass deps and integration points.

Rationale in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Shipped vs in flight in [docs/ROADMAP.md](docs/ROADMAP.md).

## Conventions

- Exported API gets doc comments with the contract's why (error mapping, idempotency, atomicity). Match the most polished precedent, not the nearest.
- Security tests carry `// See:` links to RFC/CVE/CWE references.
- New test groups go in their own `_test.go` file.
- `docs/oauth/` guides cite code by symbol, never `file.go:NNN`.
- Examples split into `main.go` (server, `--serve`) and `walkthrough.go`. `make walkthrough` regenerates `WALKTHROUGH.md`.
- `gh` needs `GH_TOKEN="$GH_PERSONAL_TOKEN"`.
- Use `#N` backlinks only when the cross-reference is the audit trail you want, and "issue N" otherwise.

## Repo-wide gotchas

- **gofmt is a CI gate** for every tracked `.go` file in every module. `make fmt` fixes it, and the cleanup commit is in `.git-blame-ignore-revs`.
- **Keep the `go` directive in lock-step** across `go.work` and every module, since stdlib CVEs need it. `make vulncheck` is the gate.
- **CodeQL reports errors as PR checks.** It flags `ParseUnverified` on request input even after verification elsewhere, and SHA-256 over a field named like a secret. Take claims from the validator's `TokenInfo`, and compare keys directly.
- **Every module releases on one tag, through dagbump.** `make release V=vX` runs `dagbump release`, which reads `.dagbump.yaml`. It pins every `github.com/panyam/oneauth*` require to `vX`, tags all modules on a commit with the in-repo replaces stripped, restores them on main, pushes, waits for the proxy to serve each module, and then creates the GitHub release. The release starts the tag vulncheck, which also waits for every module (`make wait-release`, issue 580). Between releases the requires name the last tag, and `verify-submodule-deps` (in `make test` and CI) fails on drift, on a sibling require without its in-repo replace, or on an unpublished module (`tests/*`, `docs/site`) that doesn't resolve with `GOWORK=off` (issues 553, 583). A new published module goes in `.dagbump.yaml`, `PUBLISHED` in that script, and `go.work`. `verify-submodule-deps` compares against the newest local tag, so run `git fetch --tags` before `make test` after a release. After `make ci` passes on main, local-ci-serve runs `make tag-next`, which tags the next patch if that commit is still main's head. It creates no GitHub release, so the release workflows (conformance, vulncheck, CodeQL) wait until someone publishes one. A branch open at that moment then fails `submodule-deps` until you merge main into it (PR 628).
- **CI runs every module's tests on Windows** (no `-race`). File names, `filepath.IsAbs` and Unix mode bits differ there. A Unix-only test needs `t.Skip` with the reason, and an OS-specific behavior gets a `_windows_test.go` (#502, #505).
- **Makefile recipes use `$(CURDIR)`, never `$(PWD)`.** `make -C` keeps the caller's `PWD`, so a Docker volume path from `make conformance` pointed into `tests/conformance/` and Docker mounted an empty directory (issue 526).
- **`docs/conformance/` conflicts on merge** whenever two branches each ran `make conformance`. Take the base side of `report.json`, copy in the suite entries this branch ran, then run `make conformance-report` to re-render `REPORT.md` (PR 562).
- **Local `main` can be locked by another worktree.** Cut branches from `origin/main` (`git checkout -b feat/X origin/main`).

## Issues, gaps, memories

- Work is ranked by mission (`~/.claude/skills/retriage/queue.sh`). `make conformance` runs every external suite, and a new feature keeps it green. A new issue gets `P0` to `P3` and a mission link or `waiting` with its trigger. Status lives in issues and [NEXTSTEPS.md](NEXTSTEPS.md).
- Gap analyses: [Auth0](docs/gaps/AUTH0_GAP_ANALYSIS.md), [Authlete](docs/gaps/AUTHLETE_GAP_ANALYSIS.md) (#163).
- Federated auth (oneauth + massrelay + excaliframe): [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- Design lessons are in `memories/` (index `memories/MEMORY.md`). Save memories there, not in `~/.claude/`.
