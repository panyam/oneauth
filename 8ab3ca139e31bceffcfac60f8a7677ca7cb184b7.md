# ✅ make ci passed at 8ab3ca139e31

| | |
|-|-|
| Commit | [8ab3ca139e31](https://github.com/panyam/oneauth/commit/8ab3ca139e31bceffcfac60f8a7677ca7cb184b7) |
| Branch | `main` |
| Machine | Srirams-MBP |
| Finished | 2026-12-11 03:36 UTC |
| Took | 302s |
| Summary | all passed, 3265 Go tests passed, 48 skipped |

## Steps

| Step | Result | Details |
|-|-|-|
| check-workflows | pass | workflows only run make ci-<group> |
| gofmt | pass | every tracked Go file |
| build | pass | root module |
| build-sub-modules | pass | stores/gorm stores/gae saml grpc oauth2 |
| submodule-deps | pass |  |
| tooling-tests | pass | oidf-conformance, mcpauth, oauch, conformance runner |
| test-core | pass | root module -race |
| test-stores/gorm | pass | -race |
| test-stores/gae | pass | -race |
| test-grpc | pass | -race |
| test-oauth2 | pass | -race |
| test-cmd/oneauth-server | pass | -race |
| test-cmd/oneauth | pass | -race |
| test-docs/site | pass | -race |
| gae | pass | Datastore emulator |
| govulncheck | pass | root module |
| staticcheck | pass | root module |
