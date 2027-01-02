# ✅ make ci passed at 62e2aacb7dae

| | |
|-|-|
| Commit | [62e2aacb7dae](https://github.com/panyam/oneauth/commit/62e2aacb7daef40da2e9adc96ec77c16260b20ba) |
| Branch | `toolchain-go1.27.5` |
| Machine | Srirams-MBP |
| Finished | 2026-12-10 22:30 UTC |
| Took | 374s |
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
