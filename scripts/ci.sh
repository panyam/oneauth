#!/usr/bin/env bash
# CI for oneauth, run the same way on GitHub and on a laptop (panyam/ci-actions local-ci).
# .github/workflows/ci.yml sets up Go and runs one `make ci-<group>` per job. `make ci` runs every
# group in turn except secrets and zap. scans.yml runs those two on GitHub only, since they take
# minutes.
#
#   scripts/ci.sh all|lint|test-core|test-sub-modules|gae|security|secrets|zap
#
# Each step prints `ci: <step> pass|FAIL, <details>`, and the run ends with one
# `local-ci-summary:` line. A failed step doesn't stop the others; the script exits 1 at the end.
set -uo pipefail
cd "$(dirname "$0")/.."

failed=0 passed_tests=0 skipped_tests=0 notes=()
# Each step's output also goes to <step>.log here. local-ci-serve links those logs.
log_dir=${LOCAL_CI_ARTIFACTS:-$(mktemp -d)}

# step <name> <details> <command...>: runs the command, keeps its output in <name>.log, prints it,
# and prints its result line. The command runs in this shell, so it can add to the totals.
step() {
  local name=$1 details=$2 rc=0
  echo "ci: $name start"
  shift 2
  echo "::group::$name"
  mkdir -p "$(dirname "$log_dir/$name.log")"
  "$@" >"$log_dir/$name.log" 2>&1 || rc=$?
  cat "$log_dir/$name.log"
  if [ "$rc" = 0 ]; then
    echo "::endgroup::"
    echo "ci: $name pass${details:+, $details}"
  else
    echo "::endgroup::"
    echo "ci: $name FAIL${details:+, $details}"
    failed=1
  fi
}

# gotest <dir> <go test args...>: go test -v in <dir>, adding its passes and skips to the totals.
gotest() {
  local dir=$1 out rc
  shift
  out=$(mktemp)
  (cd "$dir" && go test -v "$@") 2>&1 | tee "$out"
  rc=${PIPESTATUS[0]}
  passed_tests=$((passed_tests + $(grep -cE '^[[:space:]]*--- PASS' "$out")))
  skipped_tests=$((skipped_tests + $(grep -cE '^[[:space:]]*--- SKIP' "$out")))
  rm -f "$out"
  return "$rc"
}

free_port() {
  python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}

# The race detector needs cgo, which Windows runners lack (issues 502 and 505).
race() {
  case "${RUNNER_OS:-$(uname -s)}" in
    Windows | MINGW* | MSYS* | CYGWIN*) ;;
    *) echo -race ;;
  esac
}

# --- lint: gofmt, the build, and the conformance tooling's own tests ---------------------------

build_submodules() {
  local mod fail=0
  for mod in stores/gorm stores/gae saml grpc oauth2; do
    echo "Building $mod..."
    (cd "$mod" && go build ./...) || fail=1
  done
  return $fail
}

# Every published module requires the latest tag, and every unpublished one (tests/*, docs/site)
# resolves with GOWORK=off (issue 553). The script reads the latest tag. A shallow CI checkout has
# none, so fetch them.
submodule_deps() {
  if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
    git fetch --quiet --depth=1 origin 'refs/tags/v*:refs/tags/v*'
  else
    git fetch --quiet origin 'refs/tags/v*:refs/tags/v*'
  fi
  make verify-submodule-deps
}

# The harness clients, the MCP and OAuch tooling, and the conformance runner. The suites themselves
# need Docker and run through `make conformance` on release.
tooling_tests() {
  GOWORK=off gotest tests/oidf-conformance -count=1 ./... &&
    GOWORK=off gotest tests/mcpauth -count=1 ./... &&
    (cd tests/mcpauth && GOWORK=off go vet ./...) &&
    GOWORK=off gotest tests/oauch -count=1 ./... &&
    (cd tests/oauch && GOWORK=off go vet ./...) &&
    make conformance-check
}

lint() {
  step check-workflows "workflows only run make ci-<group>" scripts/local-ci check-workflows
  step check-binaries "no build artifacts are tracked" scripts/local-ci check-binaries
  step gofmt "every tracked Go file" make fmtcheck
  step build "root module" go build ./...
  step build-sub-modules "stores/gorm stores/gae saml grpc oauth2" build_submodules
  step submodule-deps "" submodule_deps
  step tooling-tests "oidf-conformance, mcpauth, oauch, conformance runner" tooling_tests
}

# --- test: every module, -short, with -race where cgo allows ------------------------------------

test_core() {
  # shellcheck disable=SC2046
  step test-core "root module $(race)" gotest . $(race) -count=1 -short ./...
}

test_sub_modules() {
  local mod
  for mod in stores/gorm stores/gae grpc oauth2 cmd/oneauth-server cmd/oneauth docs/site; do
    # shellcheck disable=SC2046
    step "test-$mod" "$(race)" gotest "$mod" $(race) -count=1 -short ./...
  done
}

# --- gae: the GAE store tests against a Datastore emulator of their own -------------------------

# The GAE store tests skip without DATASTORE_PROJECT_ID, so test-sub-modules never runs them. make
# testds starts the emulator from docker-compose.yml with --consistency=1.0. Here it gets its own
# compose project, container name and port, so it runs beside another session's emulator.
gae() {
  local port project rc
  port=$(free_port)
  project=oneauth-ci-$$
  export ONEAUTH_COMPOSE_PROJECT=$project
  make testds DS_PORT="$port" DS_CONTAINER_NAME="$project-datastore"
  rc=$?
  DS_PORT=$port DS_CONTAINER_NAME="$project-datastore" docker compose -f docker-compose.yml down -v
  unset ONEAUTH_COMPOSE_PROJECT
  return $rc
}

# --- security: govulncheck and staticcheck -------------------------------------------------------

security() {
  step govulncheck "root module" go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
  step staticcheck "root module" go run honnef.co/go/tools/cmd/staticcheck@latest ./...
}

# --- secrets: gitleaks over the whole history ----------------------------------------------------

secrets() {
  step gitleaks ".gitleaks.toml" make secrets
}

# --- zap: a ZAP baseline scan against a server of its own ----------------------------------------

# Report only: ZAP's alerts don't fail the step, so the scan fails only when it can't run. The
# reports go to build/zap/, which the GitHub job uploads.
zap_scan() {
  local port dir pid rc i
  port=$(free_port)
  dir=$(pwd)/build/zap
  rm -rf "$dir" && mkdir -p "$dir" && chmod a+rwx "$dir"
  cp .zap-rules.tsv "$dir/rules.tsv"
  go build -o build/oneauth-server ./cmd/oneauth-server/ || return 1
  PORT=$port \
    ADMIN_AUTH_TYPE=api-key \
    PUBLIC_URL=http://localhost:$port \
    ADMIN_API_KEY=ci-test-key \
    KEYSTORE_TYPE=memory \
    USER_STORES_TYPE=fs \
    USER_STORES_PATH="$dir/users" \
    JWT_SECRET_KEY=ci-jwt-secret-for-zap-testing-32-bytes \
    JWT_ISSUER=oneauth-ci \
    ./build/oneauth-server &
  pid=$!
  for i in $(seq 1 15); do
    curl -sf "http://localhost:$port/_ah/health" >/dev/null && break
    [ "$i" = 15 ] && { echo "oneauth-server did not come up on :$port"; kill "$pid"; return 1; }
    sleep 1
  done
  # -a alpha rules, -j the AJAX spider. 0 is clean, 1 and 2 are alerts, 3 is an error.
  docker run --rm --add-host=host.docker.internal:host-gateway -v "$dir:/zap/wrk:rw" \
    ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t "http://host.docker.internal:$port" \
    -c rules.tsv -a -j -r report.html -J report.json
  rc=$?
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  [ "$rc" -le 2 ]
}

zap() {
  step zap "baseline scan, report only, build/zap/" zap_scan
}

group=${1:-all}
case "$group" in
  lint) lint ;;
  test-core) test_core ;;
  test-sub-modules) test_sub_modules ;;
  gae) step gae "Datastore emulator" gae ;;
  security) security ;;
  secrets) secrets ;;
  zap) zap ;;
  all)
    lint
    test_core
    test_sub_modules
    step gae "Datastore emulator" gae
    security
    ;;
  *) echo "usage: $0 all|lint|test-core|test-sub-modules|gae|security|secrets|zap" >&2; exit 2 ;;
esac

result=passed
[ "$failed" = 0 ] || result=failed
summary="local-ci-summary: $group $result, $passed_tests Go tests passed, $skipped_tests skipped"
echo "$summary"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && echo "$summary" >>"$GITHUB_STEP_SUMMARY"
exit "$failed"
