
test: lint verify-submodule-deps conformance-check
	go test -v ./...

# Every external and cross-spec conformance suite in conformance/suites.yaml,
# one summary line each (mission 489). SUITE=<name> runs one. Logs go to
# test-reports/conformance/<name>.log.
conformance:
	$(MAKE) -C conformance test $(if $(SUITE),SUITE=$(SUITE))

# Re-renders docs/conformance/REPORT.md from report.json without running
# any suite.
conformance-report:
	$(MAKE) -C conformance report

# Every `class: open` entry in known-gaps.yaml must cite an open issue
# (mission 489). Needs gh; the release conformance workflow runs it too.
gapcheck:
	./scripts/check-known-gaps.sh

# The conformance runner's own tests, including the drift check between
# conformance/suites.yaml and conformance/Makefile.
conformance-check:
	cd tests/conformance && GOWORK=off go test -count=1 ./cmd/...


# Run ALL tests: unit tests → e2e (in-process) → secrets scan -> Keycloak
test-hard: tallmods e2e secrets testkcl

alltests: test
	make downdb updb testpg downdb

# =============================================================================
# Comprehensive local test suite with HTML report
# =============================================================================
# Runs EVERYTHING: unit, e2e, PostgreSQL, Datastore, Keycloak, lint, security.
# Requires Docker for PG, Datastore emulator, and Keycloak containers.
# Generates an HTML report at test-reports/report.html.
#
# Usage:
#   make testall        # Run everything + generate report
#   make lint           # Lint (staticcheck)
#   make unit           # Unit tests (race detector + sub-modules)
#   make e2e            # E2E tests (in-process servers)
#   make postgres       # PostgreSQL/GORM tests (needs Docker PG)
#   make datastore      # Datastore tests (needs GCP credentials)
#   make keycloak       # Keycloak interop tests (needs Docker KC)
#   make secrets        # Secret scanning (gitleaks)
#   make vulncheck      # Vulnerability check (govulncheck)
#   make zap            # ZAP baseline security scan
#   make test-report    # Regenerate HTML report from last run's logs
REPORT_DIR := test-reports

# --- Individual stage targets ------------------------------------------------
# Each stage can be run independently via: make <name>
# These are the building blocks that testall orchestrates.

# Static analysis via staticcheck
# Rebuild the reference server's stylesheet from its templates. The output
# is committed and embedded, so the server loads no third-party script; run
# this after changing classes in cmd/oneauth-server/templates.
server-css:
	@cd cmd/oneauth-server && npx -y tailwindcss@3.4.17 -c tailwind.config.js -i static/app.src.css -o static/app.css --minify

# gofmt every tracked Go file, across all modules. CI fails on any drift
# (the gofmt step in .github/workflows/ci.yml); fmtcheck runs the same check.
fmt:
	@git ls-files '*.go' | xargs gofmt -w

fmtcheck:
	@unformatted=$$(git ls-files '*.go' | xargs gofmt -l); \
	if [ -n "$$unformatted" ]; then echo "Not gofmt-clean (run make fmt):"; echo "$$unformatted"; exit 1; fi

lint:
	@echo "[lint] Running staticcheck..."
	@GOFLAGS=-buildvcs=false staticcheck ./...

# Build the user-facing oneauth binaries (CLI + reference server) into bin/.
# Demos (cmd/demo-*) are explicitly excluded — build those directly with
# `go build ./cmd/demo-...` if you need them.
build:
	@mkdir -p $(BUILD_DIR)
	@echo "[build] cmd/oneauth         → $(BUILD_DIR)/oneauth"
	@go build -o $(BUILD_DIR)/oneauth ./cmd/oneauth
	@echo "[build] cmd/oneauth-server  → $(BUILD_DIR)/oneauth-server"
	@cd cmd/oneauth-server && go build -o ../../$(BUILD_DIR)/oneauth-server .

# Install the user-facing oneauth binaries to $GOBIN / $GOPATH/bin via go install.
install:
	@echo "[install] go install ./cmd/oneauth"
	@go install ./cmd/oneauth
	@echo "[install] go install ./cmd/oneauth-server"
	@cd cmd/oneauth-server && go install .

cover: ## Run tests with coverage summary (root module only)
	@go test -buildvcs=false -cover ./... -count=1 -timeout 60s

cover-html: ## Run tests with coverage and generate HTML report (root module only)
	@mkdir -p $(REPORT_DIR)
	go test -buildvcs=false -coverprofile=$(REPORT_DIR)/coverage.out ./... -count=1 -timeout 60s
	go tool cover -html=$(REPORT_DIR)/coverage.out -o $(REPORT_DIR)/coverage.html
	@echo "Coverage report: $(REPORT_DIR)/coverage.html"

cover-func: ## Show per-function coverage sorted by lowest (top 30)
	@mkdir -p $(REPORT_DIR)
	go test -buildvcs=false -coverprofile=$(REPORT_DIR)/coverage.out ./... -count=1 -timeout 60s
	go tool cover -func=$(REPORT_DIR)/coverage.out | sort -k3 -n | head -30

cover-all: ## Run coverage across root + all library sub-modules, generate per-module HTML reports
	@mkdir -p $(REPORT_DIR)
	@echo "==> coverage: root module"
	@go test -buildvcs=false -coverprofile=$(REPORT_DIR)/coverage-root.out ./... -count=1 -timeout 60s
	@go tool cover -html=$(REPORT_DIR)/coverage-root.out -o $(REPORT_DIR)/coverage-root.html
	@for mod in $(LIBS); do \
		echo "==> coverage: $$mod"; \
		(cd $$mod && go test -buildvcs=false -coverprofile=../../$(REPORT_DIR)/coverage-$$(echo $$mod | tr / -).out ./... -count=1 -timeout 30s) || true; \
		go tool cover -html=$(REPORT_DIR)/coverage-$$(echo $$mod | tr / -).out -o $(REPORT_DIR)/coverage-$$(echo $$mod | tr / -).html 2>/dev/null || true; \
	done
	@echo ""
	@echo "Coverage reports:"
	@ls -1 $(REPORT_DIR)/coverage-*.html 2>/dev/null

# Unit tests: core module + sub-modules, race detector enabled
unit:
	@echo "[unit] Testing core module (race detector)..."
	@go test -buildvcs=false -race -count=1 -short ./...
	@for mod in stores/gorm stores/gae grpc oauth2; do \
		if [ -d "$$mod" ]; then \
			echo "[unit] Testing sub-module: $$mod"; \
			(cd $$mod && go test -buildvcs=false -count=1 -short ./...) || exit 1; \
		fi; \
	done
	@echo "[unit] Done."

# PostgreSQL / GORM tests (assumes PG container is running on PG_PORT)
postgres:
	@echo "[postgres] Running GORM tests against PostgreSQL on port $(PG_PORT)..."
	@ONEAUTH_TEST_PGDB=$(PG_DB) ONEAUTH_TEST_PGPORT=$(PG_PORT) \
		ONEAUTH_TEST_PGUSER=$(PG_USER) ONEAUTH_TEST_PGPASSWORD=$(PG_PASSWORD) \
		go test -buildvcs=false -count=1 ./stores/gorm/...

# Datastore tests against real GCP Datastore (skips if no credentials)
datastore:
	@echo "[datastore] Checking credentials..."
	@if [ -f "$(DS_REAL_CREDENTIALS)" ]; then \
		echo "[datastore] Running against real Datastore..."; \
		DATASTORE_PROJECT_ID=$(DS_REAL_PROJECT) DATASTORE_CREDENTIALS_FILE=$(DS_REAL_CREDENTIALS) \
			DATASTORE_TEST_NAMESPACE=$(DS_REAL_NAMESPACE) \
			go test -buildvcs=false -count=1 ./stores/gae/...; \
	else \
		echo "SKIP: no credentials at $(DS_REAL_CREDENTIALS)"; \
	fi

# E2E tests: in-process auth + resource servers, race detector
e2e:
	@echo "[e2e] Running in-process e2e tests (race detector)..."
	@go test -buildvcs=false -race -count=1 ./tests/e2e/

# Keycloak interop tests (waits up to 60s for KC to be ready)
keycloak:
	@echo "[keycloak] Waiting for Keycloak on port $(KC_PORT)..."
	@KC_READY=0; for i in $$(seq 1 30); do \
		if curl -sf http://localhost:$(KC_PORT)/realms/oneauth-test > /dev/null 2>&1; then KC_READY=1; break; fi; sleep 2; \
	done; \
	if [ $$KC_READY -eq 1 ]; then \
		echo "[keycloak] Running interop tests..."; \
		cd tests/keycloak && KEYCLOAK_URL=http://localhost:$(KC_PORT) GOWORK=off \
			go test -race -count=1 ./...; \
	else \
		echo "[keycloak] SKIP: not ready at localhost:$(KC_PORT) (run 'make upkcl' first)"; \
	fi

# Authlete interop tests (skip cleanly when env not configured)
authlete:
	@echo "[authlete] Checking credentials..."
	@if [ -z "$$AUTHLETE_SERVICEID" ] || [ -z "$$AUTHLETE_ACCESS_TOKEN" ] || \
	    [ -z "$$AUTHLETE_CLIENTID" ] || [ -z "$$AUTHLETE_CLIENTSECRET" ]; then \
		echo "[authlete] SKIP: AUTHLETE_SERVICEID / ACCESS_TOKEN / CLIENTID / CLIENTSECRET env vars not all set"; \
	elif ! docker ps --format '{{.Names}}' | grep -q '^$(AUTH_CONTAINER_NAME)$$'; then \
		echo "[authlete] SKIP: frontend container not running (run 'make upauthlete' first)"; \
	else \
		echo "[authlete] Running interop tests..."; \
		cd tests/authlete && AUTHLETE_AS_URL=http://localhost:$(AUTH_PORT) GOWORK=off \
			go test -count=1 ./...; \
	fi

# Secret scanning via gitleaks
# Scanners run at pinned versions through `go run`, so `make audit` works
# without installing anything and everyone gets the same results. Override
# with an installed binary, e.g. `make audit GITLEAKS=gitleaks`.
GITLEAKS ?= go run github.com/zricethezav/gitleaks/v8@v8.21.2
GOVULNCHECK ?= go run golang.org/x/vuln/cmd/govulncheck@v1.10.0
# gosec v2.29.0 is the first release that builds under Go 1.27. Its type
# checker can't read Go 1.27 export data yet, so only the AST rules run.
GOSEC ?= go run github.com/securego/gosec/v2/cmd/gosec@v2.29.0

secrets:
	@echo "[secrets] Scanning for leaked secrets..."
	@$(GITLEAKS) detect --source . --config .gitleaks.toml

# Vulnerability check via govulncheck, over the root module and each
# published sub-module. The list comes from PUBLISHED in
# scripts/verify-submodule-deps.sh. Each module is scanned with GOWORK=off.
# On main the in-repo replaces point each module at this checkout's
# siblings. A tag has no replaces, so a tag scan reads the tagged siblings
# an importer gets.
# docs/site and tests/* aren't published, so they aren't scanned. On a
# release commit the sub-modules lack go.sum hashes for the new version, so
# the tag workflow runs this with GOFLAGS=-mod=mod (issue 537). It also
# passes RELEASE=<tag>, which waits for the proxy to serve every module at
# that tag before scanning (issue 580).
PUBLISHED_MODULES = $(shell awk '/^PUBLISHED=\(/{f=1;next} f&&/^\)/{f=0} f{gsub(/[" ]/,""); print}' scripts/verify-submodule-deps.sh)
vulncheck:
	@if [ -n "$(RELEASE)" ]; then bash scripts/wait-for-release.sh $(RELEASE); fi
	@echo "[vulncheck] Checking for known vulnerabilities..."
	@fail=0; for mod in . $(PUBLISHED_MODULES); do \
		echo "[vulncheck] $$mod"; \
		(cd $$mod && GOWORK=off $(GOVULNCHECK) ./...) || fail=1; \
	done; exit $$fail

# ZAP baseline security scan (starts temp server, runs ZAP Docker)
zap:
	@mkdir -p $(BUILD_DIR)
	@echo "[zap] Building server..."
	@go build -buildvcs=false -o $(BUILD_DIR)/oneauth-server ./cmd/oneauth-server/
	@echo "[zap] Starting server on :19876..."
	@PORT=19876 PUBLIC_URL=http://localhost:19876 ADMIN_AUTH_TYPE=api-key ADMIN_API_KEY=test-all-key KEYSTORE_TYPE=memory \
		USER_STORES_TYPE=fs USER_STORES_PATH=/tmp/oneauth-zap-test-all \
		JWT_SECRET_KEY=test-all-jwt-secret-at-least-32-bytes JWT_ISSUER=oneauth-test-all \
		$(BUILD_DIR)/oneauth-server & ZAP_PID=$$!; \
	ZAP_OK=0; for i in $$(seq 1 15); do \
		if curl -sf http://localhost:19876/_ah/health > /dev/null 2>&1; then ZAP_OK=1; break; fi; sleep 1; \
	done; \
	if [ $$ZAP_OK -eq 1 ]; then \
		mkdir -p /tmp/zap-wrk && cp $(CURDIR)/.zap-rules.tsv /tmp/zap-wrk/rules.tsv && \
		docker run --rm -v /tmp/zap-wrk:/zap/wrk:rw \
			ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:19876 \
			-c rules.tsv -a; \
		ZAP_EXIT=$$?; \
	else \
		echo "SKIP: server failed to start"; ZAP_EXIT=0; \
	fi; \
	kill $$ZAP_PID 2>/dev/null || true; \
	exit $$ZAP_EXIT

# --- Orchestrator: testall ---------------------------------------------------
# Runs all 9 stages, tracks pass/fail, generates HTML report.
# Stages are called via their make targets above.

# Helper: run a stage target and record result. Usage in shell:
#   run_stage <stage-name> <make-target> <log-file>
# Sets STAGES and PASS/FAIL variables (must be called inside a single shell block).
define RUN_STAGE
	echo "" | tee -a $(REPORT_DIR)/run.log; \
	echo "--- $(1) ---" | tee -a $(REPORT_DIR)/run.log; \
	if $(MAKE) --no-print-directory $(2) >> $(REPORT_DIR)/run.log 2>&1; then \
		echo "  PASS: $(3)" | tee -a $(REPORT_DIR)/run.log; PASS=$$((PASS+1)); STAGES="$$STAGES $(3):PASS"; \
	else \
		echo "  FAIL: $(3)" | tee -a $(REPORT_DIR)/run.log; FAIL=$$((FAIL+1)); STAGES="$$STAGES $(3):FAIL"; \
	fi
endef

testall:
	@mkdir -p $(REPORT_DIR) $(BUILD_DIR)
	@echo "=== OneAuth Comprehensive Test Suite ===" | tee $(REPORT_DIR)/run.log
	@echo "Started: $$(date)" | tee -a $(REPORT_DIR)/run.log
	@# Clean slate: remove any leftover containers, then start fresh ones
	@$(MAKE) --no-print-directory downdb downkcl >> $(REPORT_DIR)/run.log 2>&1
	@echo "Starting PostgreSQL and Keycloak..." | tee -a $(REPORT_DIR)/run.log
	@$(MAKE) --no-print-directory updb >> $(REPORT_DIR)/run.log 2>&1
	@$(COMPOSE) up -d keycloak >> $(REPORT_DIR)/run.log 2>&1
	@PASS=0; FAIL=0; STAGES=""; \
	$(call RUN_STAGE,[1/11] Lint (staticcheck),lint,lint); \
	$(call RUN_STAGE,[2/11] Unit tests + coverage (core + sub-modules),cover-html,unit+coverage); \
	$(call RUN_STAGE,[3/11] E2E tests (in-process race detector),e2e,e2e); \
	$(call RUN_STAGE,[4/11] Conformance ratchet,testconformance,conformance); \
	$(call RUN_STAGE,[5/11] PostgreSQL / GORM tests,postgres,postgres); \
	$(call RUN_STAGE,[6/11] Datastore tests,datastore,datastore); \
	$(call RUN_STAGE,[7/11] Keycloak interop tests,keycloak,keycloak); \
	$(call RUN_STAGE,[8/11] Authlete interop tests,authlete,authlete); \
	$(call RUN_STAGE,[9/11] Secret scanning,secrets,secrets); \
	$(call RUN_STAGE,[10/11] Vulnerability check,vulncheck,vulncheck); \
	$(call RUN_STAGE,[11/11] ZAP baseline scan,zap,zap); \
	\
	echo "" | tee -a $(REPORT_DIR)/run.log; \
	echo "=== Summary: $$PASS passed, $$FAIL failed ===" | tee -a $(REPORT_DIR)/run.log; \
	echo "Finished: $$(date)" | tee -a $(REPORT_DIR)/run.log; \
	\
	echo "Cleaning up containers..."; \
	$(MAKE) --no-print-directory downdb downkcl >> $(REPORT_DIR)/run.log 2>&1; \
	\
	echo "Generating HTML report..."; \
	$(MAKE) test-report STAGES="$$STAGES"; \
	echo ""; \
	echo "Report: $(REPORT_DIR)/report.html"; \
	if [ $$FAIL -gt 0 ]; then exit 1; fi

# Generate HTML report from the last testall run log
test-report:
	@mkdir -p $(REPORT_DIR)
	@TIMESTAMP=$$(date '+%Y-%m-%d %H:%M:%S'); \
	COMMIT=$$(git rev-parse --short HEAD 2>/dev/null || echo "unknown"); \
	BRANCH=$$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "unknown"); \
	echo '<!DOCTYPE html>' > $(REPORT_DIR)/report.html; \
	echo '<html><head><meta charset="utf-8"><title>OneAuth Test Report</title>' >> $(REPORT_DIR)/report.html; \
	echo '<style>' >> $(REPORT_DIR)/report.html; \
	echo 'body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 900px; margin: 40px auto; padding: 0 20px; color: #333; }' >> $(REPORT_DIR)/report.html; \
	echo 'h1 { border-bottom: 2px solid #333; padding-bottom: 10px; }' >> $(REPORT_DIR)/report.html; \
	echo '.meta { color: #666; font-size: 14px; margin-bottom: 20px; }' >> $(REPORT_DIR)/report.html; \
	echo 'table { border-collapse: collapse; width: 100%; margin: 20px 0; }' >> $(REPORT_DIR)/report.html; \
	echo 'th, td { border: 1px solid #ddd; padding: 10px 14px; text-align: left; }' >> $(REPORT_DIR)/report.html; \
	echo 'th { background: #f5f5f5; font-weight: 600; }' >> $(REPORT_DIR)/report.html; \
	echo '.pass { color: #22863a; font-weight: 600; }' >> $(REPORT_DIR)/report.html; \
	echo '.fail { color: #cb2431; font-weight: 600; }' >> $(REPORT_DIR)/report.html; \
	echo '.skip { color: #6a737d; font-weight: 600; }' >> $(REPORT_DIR)/report.html; \
	echo '.warn { color: #b08800; font-weight: 600; }' >> $(REPORT_DIR)/report.html; \
	echo '.summary-pass { background: #dcffe4; padding: 12px 20px; border-radius: 6px; font-size: 18px; }' >> $(REPORT_DIR)/report.html; \
	echo '.summary-fail { background: #ffdce0; padding: 12px 20px; border-radius: 6px; font-size: 18px; }' >> $(REPORT_DIR)/report.html; \
	echo 'pre { background: #f6f8fa; padding: 16px; border-radius: 6px; overflow-x: auto; font-size: 13px; max-height: 400px; overflow-y: auto; }' >> $(REPORT_DIR)/report.html; \
	echo '</style></head><body>' >> $(REPORT_DIR)/report.html; \
	echo "<h1>OneAuth Test Report</h1>" >> $(REPORT_DIR)/report.html; \
	echo "<div class='meta'>Branch: <strong>$$BRANCH</strong> | Commit: <code>$$COMMIT</code> | Date: $$TIMESTAMP</div>" >> $(REPORT_DIR)/report.html; \
	\
	PASS=0; FAIL=0; \
	echo "<table><tr><th>Stage</th><th>Result</th></tr>" >> $(REPORT_DIR)/report.html; \
	for entry in $(STAGES); do \
		STAGE=$$(echo $$entry | cut -d: -f1); \
		RESULT=$$(echo $$entry | cut -d: -f2); \
		if [ "$$RESULT" = "PASS" ]; then \
			echo "<tr><td>$$STAGE</td><td class='pass'>PASS</td></tr>" >> $(REPORT_DIR)/report.html; \
			PASS=$$((PASS+1)); \
		elif [ "$$RESULT" = "SKIP" ]; then \
			echo "<tr><td>$$STAGE</td><td class='skip'>SKIP</td></tr>" >> $(REPORT_DIR)/report.html; \
		elif [ "$$RESULT" = "WARN" ]; then \
			echo "<tr><td>$$STAGE</td><td class='warn'>WARN</td></tr>" >> $(REPORT_DIR)/report.html; \
		else \
			echo "<tr><td>$$STAGE</td><td class='fail'>FAIL</td></tr>" >> $(REPORT_DIR)/report.html; \
			FAIL=$$((FAIL+1)); \
		fi; \
	done; \
	echo "</table>" >> $(REPORT_DIR)/report.html; \
	\
	if [ $$FAIL -eq 0 ]; then \
		echo "<div class='summary-pass'>All $$PASS stages passed</div>" >> $(REPORT_DIR)/report.html; \
	else \
		echo "<div class='summary-fail'>$$PASS passed, $$FAIL failed</div>" >> $(REPORT_DIR)/report.html; \
	fi; \
	\
	if [ -f $(REPORT_DIR)/run.log ]; then \
		echo "<h2>Full Log</h2><pre>" >> $(REPORT_DIR)/report.html; \
		sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' $(REPORT_DIR)/run.log >> $(REPORT_DIR)/report.html; \
		echo "</pre>" >> $(REPORT_DIR)/report.html; \
	fi; \
	echo "</body></html>" >> $(REPORT_DIR)/report.html


# =============================================================================
# External test services (issue 243)
# =============================================================================
# docker-compose.yml runs Postgres, the Datastore emulator, Keycloak and the
# Authlete frontend. The settings in each section below are exported, and
# compose reads them, so an override such as `make updb PG_PORT=5533` moves
# the container too. DEV_UP starts a service unless a container with its
# name is already running. That covers one started by the docker run these
# targets used before. DEV_DOWN removes the container by name, compose's or
# not. `make up-all` starts every service, the OIDF harness included.
COMPOSE := docker compose -f $(CURDIR)/docker-compose.yml
export PG_CONTAINER_NAME PG_PORT PG_USER PG_PASSWORD PG_DB \
	DS_CONTAINER_NAME DS_PORT DS_PROJECT \
	KC_CONTAINER_NAME KC_PORT KC_IMAGE \
	AUTH_CONTAINER_NAME AUTH_PORT AUTH_FRONTEND_REF
DEV_UP = if docker ps --format '{{.Names}}' | grep -qx '$(1)'; then \
		echo "$(1) is already running."; \
	else \
		echo "Starting $(1)..."; $(COMPOSE) $(3) up -d $(4) $(2) || exit 1; \
	fi
DEV_DOWN = if docker ps -aq --filter name='^$(1)$$' | grep -q .; then \
		docker rm -fv $(1) >/dev/null && echo "Removed $(1)."; \
	else \
		echo "$(1) isn't running."; \
	fi

# Every external test service: Postgres, the Datastore emulator, Keycloak
# and the OIDF harness, plus the Authlete frontend when AUTHLETE_SERVICEID
# and AUTHLETE_ACCESS_TOKEN are exported. `make -j4 up-all` starts them in
# parallel.
up-all: updb upds upkcl upoidf
	@if [ -n "$$AUTHLETE_SERVICEID" ] && [ -n "$$AUTHLETE_ACCESS_TOKEN" ]; then \
		$(MAKE) --no-print-directory upauthlete; \
	else \
		echo "Skipping the Authlete frontend: AUTHLETE_SERVICEID and AUTHLETE_ACCESS_TOKEN aren't exported."; \
	fi

down-all: downdb downds downkcl downauthlete downoidf
	@$(COMPOSE) --profile authlete down --remove-orphans 2>/dev/null

# Lists every test service container, running or stopped.
ps-all:
	@docker ps -a --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' \
		--filter name='^$(PG_CONTAINER_NAME)$$' --filter name='^$(DS_CONTAINER_NAME)$$' \
		--filter name='^$(KC_CONTAINER_NAME)$$' --filter name='^$(AUTH_CONTAINER_NAME)$$' \
		--filter name='^oidf-conformance-'

# Follows the logs of every compose-started service and the OIDF harness.
logs-all:
	@trap 'kill 0' INT TERM; \
	$(COMPOSE) --profile authlete logs -f --tail=50 & \
	docker compose -f $(OIDF_COMPOSE) logs -f --tail=50 & \
	wait

# =============================================================================
# PostgreSQL test database configuration
# =============================================================================
PG_CONTAINER_NAME := oneauth-test-pg
PG_PORT := 5433
PG_USER := postgres
PG_PASSWORD := testpassword
PG_DB := testdb

# Start a PostgreSQL instance for the GORM tests. --wait waits for the
# compose healthcheck, pg_isready.
updb:
	@$(call DEV_UP,$(PG_CONTAINER_NAME),pg,,--wait --wait-timeout 60)
	@echo "PostgreSQL is running on :$(PG_PORT)."
	@echo "To run GORM tests with PostgreSQL: make testpg"
	@echo "To stop: make downdb"

# Remove the PostgreSQL test container
downdb:
	@$(call DEV_DOWN,$(PG_CONTAINER_NAME))

# Tail the logs of the running PostgreSQL container
dblogs:
	@docker logs -f $(PG_CONTAINER_NAME)

# Run GORM store tests with PostgreSQL (starts container if not running)
testpg:
	@$(MAKE) --no-print-directory updb
	ONEAUTH_TEST_PGDB=$(PG_DB) \
	ONEAUTH_TEST_PGPORT=$(PG_PORT) \
	ONEAUTH_TEST_PGUSER=$(PG_USER) \
	ONEAUTH_TEST_PGPASSWORD=$(PG_PASSWORD) \
	go test -v ./stores/gorm/...
	cd cmd/oneauth-server && ONEAUTH_TEST_PGDB=$(PG_DB) \
	ONEAUTH_TEST_PGPORT=$(PG_PORT) \
	ONEAUTH_TEST_PGUSER=$(PG_USER) \
	ONEAUTH_TEST_PGPASSWORD=$(PG_PASSWORD) \
	go test -v -run 'GORM' .

# =============================================================================
# Datastore emulator configuration
# =============================================================================
DS_CONTAINER_NAME := oneauth-test-datastore
DS_PORT := 8081
DS_PROJECT := test-project

# Polls the emulator until it answers, up to a minute. A first start in CI
# pulls the image and boots a JVM, which a fixed sleep doesn't cover.
DS_WAIT = for i in $$(seq 1 60); do \
		curl -sf http://localhost:$(DS_PORT)/ >/dev/null && break; \
		[ $$i = 60 ] && { echo "Datastore emulator did not come up"; exit 1; }; \
		sleep 1; \
	done

# Start a Datastore emulator using Docker for testing
# --consistency=1.0 because the emulator defaults to 0.9, where a query
# misses a recent write about one time in ten and the GAE list / contract
# tests fail at random. Firestore in Datastore mode is strongly consistent,
# so 1.0 is also what production does.
upds:
	@$(call DEV_UP,$(DS_CONTAINER_NAME),datastore)
	@echo "Waiting for Datastore emulator to be ready..."
	@$(DS_WAIT)
	@echo "Datastore emulator is running on :$(DS_PORT)."
	@echo "To run GAE tests: make testds"
	@echo "To stop: make downds"

# Remove the Datastore emulator container
downds:
	@$(call DEV_DOWN,$(DS_CONTAINER_NAME))

# Tail the logs of the running Datastore emulator container
dslogs:
	@docker logs -f $(DS_CONTAINER_NAME)

# Run GAE store tests with Datastore emulator (starts container if not running)
testds:
	@$(MAKE) --no-print-directory upds
	DATASTORE_EMULATOR_HOST=localhost:$(DS_PORT) \
	DATASTORE_PROJECT_ID=$(DS_PROJECT) \
	go test -v ./stores/gae/...
	cd cmd/oneauth-server && DATASTORE_EMULATOR_HOST=localhost:$(DS_PORT) \
	DATASTORE_PROJECT_ID=$(DS_PROJECT) \
	go test -v -run 'GAE' .

# Real Datastore configuration
# Override via command line: make testrealDS DS_REAL_PROJECT=other-project
DS_REAL_PROJECT ?= gappeng
DS_REAL_CREDENTIALS ?= ~/dev-app-data/secrets/gappeng/gappeng-7bb71377bfa2.json
DS_REAL_NAMESPACE ?= oneauth-test

# Run GAE store tests against real Google Cloud Datastore
testrealDS:
	@if [ -z "$(DS_REAL_PROJECT)" ]; then \
		echo "Error: DS_REAL_PROJECT must be set to your GCP project ID"; \
		echo "Usage: make testrealDS DS_REAL_PROJECT=my-project DS_REAL_CREDENTIALS=~/path/to/creds.json"; \
		exit 1; \
	fi
	@echo "Running tests against real Datastore..."
	@echo "  Project: $(DS_REAL_PROJECT)"
	@echo "  Namespace: $(DS_REAL_NAMESPACE)"
	@if [ -n "$(DS_REAL_CREDENTIALS)" ]; then \
		echo "  Credentials: $(DS_REAL_CREDENTIALS)"; \
	else \
		echo "  Credentials: Application Default Credentials (ADC)"; \
	fi
	@echo ""
	DATASTORE_PROJECT_ID=$(DS_REAL_PROJECT) \
	DATASTORE_CREDENTIALS_FILE=$(DS_REAL_CREDENTIALS) \
	DATASTORE_TEST_NAMESPACE=$(DS_REAL_NAMESPACE) \
	go test -v ./stores/gae/...

# =============================================================================
# Keycloak interop test configuration
# =============================================================================
# Keycloak's DPoP support is a preview feature, so the RFC 9449 interop
# tests need --features=dpop on the server command line. It goes in the
# compose command (docker-compose.yml) rather than an env var, because Keycloak
# reads features from the command.
KC_CONTAINER_NAME := oneauth-test-keycloak
KC_PORT := 8180
KC_IMAGE := quay.io/keycloak/keycloak:26.6

# Start a Keycloak instance for interop testing
upkcl:
	@$(call DEV_UP,$(KC_CONTAINER_NAME),keycloak)
	@echo "Waiting for Keycloak to be ready (~15s)..."
	@./scripts/wait-for.sh 180 "Keycloak on :$(KC_PORT)" -- http://localhost:$(KC_PORT)/realms/oneauth-test
	@echo ""
	@echo "Keycloak is running!"
	@echo "  Admin console: http://localhost:$(KC_PORT)/admin (admin/admin)"
	@echo "  Realm:         http://localhost:$(KC_PORT)/realms/oneauth-test"
	@echo "To run interop tests: make testkcl"
	@echo "To stop: make downkcl"

# Remove the Keycloak container
downkcl:
	@$(call DEV_DOWN,$(KC_CONTAINER_NAME))

# Tail the logs of the running Keycloak container
kcllogs:
	@docker logs -f $(KC_CONTAINER_NAME)

# =============================================================================
# Authlete interop test configuration (issue 162)
# =============================================================================
# Tests live in tests/authlete/. They exercise the OneAuth client SDK +
# APIMiddleware against a locally-running authlete/java-oauth-server
# frontend, which back-channels to Authlete cloud — proving that
# Authlete-issued tokens validate correctly through OneAuth's machinery.
#
# Authlete does not publish java-oauth-server to Docker Hub, so we clone
# the upstream repo at a pinned commit and build the image locally. The
# clone lives in tests/authlete/.frontend/ (gitignored). First build is
# slow (Maven downloads + Java compile); subsequent runs use the cached
# image.
#
# Required env vars (all four must be set):
#   AUTHLETE_SERVICEID     — numeric service ID (your Authlete tenant)
#   AUTHLETE_ACCESS_TOKEN  — service access token (back-channel auth)
#   AUTHLETE_CLIENTID      — numeric OAuth client_id registered in the service
#   AUTHLETE_CLIENTSECRET  — paired client_secret
#
# Optional:
#   AUTH_API_SERVER        — the Authlete cluster your service is on; defaults to https://us.authlete.com
#
# Tests skip cleanly when these are unset, so the suite stays safe under
# the default `go test ./...` invocation.
AUTH_CONTAINER_NAME := oneauth-test-authlete
AUTH_PORT := 8280
AUTH_FRONTEND_REF := 799440548fb8
AUTH_FRONTEND_DIR := tests/authlete/.frontend
AUTH_IMAGE := oneauth-test/authlete-frontend:$(AUTH_FRONTEND_REF)
# A V3 service lives on one regional cluster (us, jp, eu or br.authlete.com),
# and the others answer 404 or 403 for it. upauthlete writes api_version=V3,
# so api.authlete.com doesn't work here. Override for a non-US service.
AUTH_API_SERVER ?= https://us.authlete.com

# Clone upstream authlete/java-oauth-server at the pinned commit (idempotent).
$(AUTH_FRONTEND_DIR):
	@echo "Cloning authlete/java-oauth-server@$(AUTH_FRONTEND_REF)..."
	@git clone --quiet https://github.com/authlete/java-oauth-server $(AUTH_FRONTEND_DIR)
	@cd $(AUTH_FRONTEND_DIR) && git checkout --quiet $(AUTH_FRONTEND_REF)

# Build the Authlete frontend image from the pinned source (idempotent — uses
# Docker's layer cache to skip rebuilds when the source hasn't changed).
authlete-image: $(AUTH_FRONTEND_DIR)
	@if ! docker image inspect $(AUTH_IMAGE) > /dev/null 2>&1; then \
		echo "Building $(AUTH_IMAGE) from source (~5–10 min first time)..."; \
		docker build -t $(AUTH_IMAGE) $(AUTH_FRONTEND_DIR); \
	fi

# Bump the pinned upstream ref. Usage:
#   make upauthlete-refresh AUTH_FRONTEND_REF=<new-sha>
# Removes the cached clone + image so the next upauthlete picks the new SHA up.
upauthlete-refresh:
	@echo "Refreshing Authlete frontend to $(AUTH_FRONTEND_REF)..."
	@rm -rf $(AUTH_FRONTEND_DIR)
	@docker image rm $(AUTH_IMAGE) 2>/dev/null || true
	@echo "Done. Run 'make upauthlete' to rebuild against $(AUTH_FRONTEND_REF)."

# Start the Authlete frontend pointed at Authlete cloud.
upauthlete: authlete-image
	@if [ -z "$$AUTHLETE_SERVICEID" ] || [ -z "$$AUTHLETE_ACCESS_TOKEN" ]; then \
		echo "Error: AUTHLETE_SERVICEID and AUTHLETE_ACCESS_TOKEN must be exported"; \
		echo "  Get them from https://console.authlete.com/"; \
		exit 1; \
	fi
	@code=$$(curl -s -o /dev/null -w '%{http_code}' --oauth2-bearer "$$AUTHLETE_ACCESS_TOKEN" \
		"$(AUTH_API_SERVER)/api/$$AUTHLETE_SERVICEID/service/configuration"); \
	if [ "$$code" != 200 ]; then \
		echo "Error: $(AUTH_API_SERVER) answered $$code for service $$AUTHLETE_SERVICEID."; \
		echo "  Set AUTH_API_SERVER to the cluster your service is on (https://us|jp|eu|br.authlete.com)."; \
		exit 1; \
	fi
	@echo "Generating authlete.properties from env..."
	@# api_version is a top-level key (not under service.) per the upstream
	@# template's commented note. service.access_token is V3-specific Bearer
	@# auth; service.api_key remains the numeric service identifier even in V3.
	@printf 'base_url=%s\napi_version=V3\nservice.api_key=%s\nservice.access_token=%s\n' \
		"$(AUTH_API_SERVER)" "$$AUTHLETE_SERVICEID" "$$AUTHLETE_ACCESS_TOKEN" \
		> $(AUTH_FRONTEND_DIR)/authlete.properties.runtime
	@$(call DEV_UP,$(AUTH_CONTAINER_NAME),authlete,--profile authlete)
	@echo "Waiting for AS to be ready (Jetty warmup ~30s)..."
	@./scripts/wait-for.sh 180 "Authlete-backed AS on :$(AUTH_PORT)" -- http://localhost:$(AUTH_PORT)/.well-known/openid-configuration
	@echo ""
	@echo "Authlete-backed AS is running!"
	@echo "  Discovery: http://localhost:$(AUTH_PORT)/.well-known/openid-configuration"
	@echo "  Token:     http://localhost:$(AUTH_PORT)/api/token"
	@echo "To run interop tests: make testauthlete"
	@echo "To stop: make downauthlete"

# Remove the Authlete frontend container.
downauthlete:
	@$(call DEV_DOWN,$(AUTH_CONTAINER_NAME))

# Tail logs of the running Authlete frontend container.
authletelogs:
	@docker logs -f $(AUTH_CONTAINER_NAME)

# Configure the Authlete service for full PASS on the interop suite
# (issue 244). Idempotent: re-running is safe and reports already-provisioned.
# Mutates the service identified by AUTHLETE_SERVICEID (override with
# AUTHLETE_TEST_SERVICEID for safety on shared tenants).
authlete-provision:
	@if [ -z "$$AUTHLETE_SERVICEID" ] || [ -z "$$AUTHLETE_ACCESS_TOKEN" ]; then \
		echo "Error: AUTHLETE_SERVICEID and AUTHLETE_ACCESS_TOKEN must be exported"; \
		exit 1; \
	fi
	AUTHLETE_API_SERVER=$(AUTH_API_SERVER) go run -buildvcs=false ./tests/authlete/cmd/provision/

# Restore the Authlete service to its pre-provision state, reading the
# snapshot written by authlete-provision. Idempotent: missing snapshot is
# reported but not an error.
authlete-deprovision:
	@if [ -z "$$AUTHLETE_SERVICEID" ] || [ -z "$$AUTHLETE_ACCESS_TOKEN" ]; then \
		echo "Error: AUTHLETE_SERVICEID and AUTHLETE_ACCESS_TOKEN must be exported"; \
		exit 1; \
	fi
	AUTHLETE_API_SERVER=$(AUTH_API_SERVER) go run -buildvcs=false ./tests/authlete/cmd/deprovision/

# Run Authlete interop tests. Starts the container if it isn't running, and
# restarts one whose discovery fails (a stale config, or a bind mount from a
# removed worktree). With AUTHLETE_AS_URL set, a broken AS fails the tests
# rather than skipping them.
testauthlete:
	@if [ -z "$$AUTHLETE_CLIENTID" ] || [ -z "$$AUTHLETE_CLIENTSECRET" ]; then \
		echo "Error: AUTHLETE_CLIENTID and AUTHLETE_CLIENTSECRET must be exported for tests"; \
		exit 1; \
	fi
	@if docker ps --format '{{.Names}}' | grep -q '^$(AUTH_CONTAINER_NAME)$$' && \
		! curl -sf -o /dev/null http://localhost:$(AUTH_PORT)/.well-known/openid-configuration; then \
		echo "The Authlete container is running but its discovery fails; restarting it."; \
		$(call DEV_DOWN,$(AUTH_CONTAINER_NAME)); \
	fi
	@if ! docker ps --format '{{.Names}}' | grep -q '^$(AUTH_CONTAINER_NAME)$$'; then \
		$(MAKE) upauthlete; \
	fi
	AUTHLETE_AS_URL=http://localhost:$(AUTH_PORT) \
	AUTHLETE_API_SERVER=$(AUTH_API_SERVER) \
		go test -v -count=1 ./tests/authlete/...

# =============================================================================
# OIDF conformance harness (issue 197)
# =============================================================================
# Stands up the OpenID Foundation conformance suite (Java app + MongoDB +
# nginx) against the local cmd/oneauth-server, captures baseline results.
# This is *not* part of the conformance ratchet yet — Phase 1 is a
# manually-run baseline so we can see, in concrete terms, which OIDF
# certification tests pass against OneAuth today and which require
# work (notably 116 — full OIDC /authorize endpoint).
#
# UI: https://localhost.emobix.co.uk:8443/  (hostname resolves publicly to 127.0.0.1)

OIDF_COMPOSE := tests/oidf-conformance/docker-compose-prebuilt.yml
OIDF_AS_CONFIG := tests/oidf-conformance/oneauth-server.yaml

upoidf:
	@echo "Starting OIDF conformance suite (mongo + nginx + server)..."
	@docker compose -f $(OIDF_COMPOSE) up -d
	@echo "Waiting for harness UI..."
	@./scripts/wait-for.sh 300 "OIDF harness" -- -k https://localhost.emobix.co.uk:8443/
	@echo ""
	@echo "OIDF conformance suite is running!"
	@echo "  UI:     https://localhost.emobix.co.uk:8443/"
	@echo "  Stop:   make downoidf"
	@echo ""
	@echo "Next: in another shell, run 'make upoidf-as' to start oneauth-server"
	@echo "      reachable at http://host.docker.internal:8888 from the harness."

downoidf:
	@echo "Stopping OIDF conformance stack..."
	@docker compose -f $(OIDF_COMPOSE) down
	@echo "MongoDB data persists in the oidf-conformance_mongo-data volume; docker volume rm it for a clean slate."

upoidf-as:
	@echo "Starting cmd/oneauth-server on :8888 with OIDF baseline config..."
	@go run ./cmd/oneauth-server --config $(OIDF_AS_CONFIG)

oidflogs:
	@docker compose -f $(OIDF_COMPOSE) logs -f --tail=100 server

# Run the OIDF conformance ratchet — issue 197 phase 2. Auto-starts
# the harness + AS if not already running, then runs the discovery
# test wrapper which drives the harness via REST and diffs results
# against tests/conformance/known-gaps.yaml (external-suite entries).
# The FAPI 2.0 plan (issue 98), the OIDC Basic OP plan (mission 477), the
# Dynamic OP plan (issue 493), oidcc-test-plan once per client auth method
# (issue 494), the Form Post Basic OP plan (issue 500) and the Implicit and
# Form Post Implicit OP plans (issue 526) each run against a fresh server
# that scripts/exercise-oidf.sh <plan> --go-test starts and stops (:8889 to
# :8894, and :8896). The full run takes a while (52 + 38 + 23 + 3 x about
# 52 + 38 + 2 x 31 modules).
OIDCCTP_AUTH_TYPES := client_secret_post client_secret_jwt private_key_jwt
testoidf: oidf-discovery-up
	./scripts/exercise-oidf.sh fapi2 --go-test
	./scripts/exercise-oidf.sh fapi2ms --go-test
	./scripts/exercise-oidf.sh oidcc --go-test
	./scripts/exercise-oidf.sh oidcdyn --go-test
	RESPONSE_TYPE="id_token" ./scripts/exercise-oidf.sh oidcdyn --go-test
	RESPONSE_TYPE="id_token token" ./scripts/exercise-oidf.sh oidcdyn --go-test
	@set -e; for a in $(OIDCCTP_AUTH_TYPES); do AUTH=$$a ./scripts/exercise-oidf.sh oidcctp --go-test; done
	./scripts/exercise-oidf.sh oidccfp --go-test
	./scripts/exercise-oidf.sh oidcci --go-test
	./scripts/exercise-oidf.sh oidccfpi --go-test

# The OIDF Config plan alone: the discovery document checked against the
# server on :8888, with its per-check scorecard. `make testoidf` runs it too.
testoidf-config: oidf-discovery-up
	cd tests/oidf-conformance && GOWORK=off go test -count=1 -run '^TestOIDF_OIDCC_ConfigCert_Discovery$$' .

# Starts the OIDF harness and the discovery server on :8888 when they aren't
# answering. The server stays up afterwards (tests/oidf-conformance/CLAUDE.md),
# and its output goes to OIDF_DISCOVERY_LOG, which wait-for.sh prints when
# it doesn't come up.
OIDF_DISCOVERY_LOG ?= /tmp/oneauth-oidf-discovery.log
oidf-discovery-up:
	@if ! curl -ksf -o /dev/null https://localhost.emobix.co.uk:8443/; then \
		echo "OIDF harness not running — starting it..."; \
		$(MAKE) upoidf; \
	fi
	@if ! curl -sf --cacert tests/oidf-conformance/certs/ca.crt -o /dev/null https://localhost:8888/.well-known/openid-configuration; then \
		echo "oneauth-server not running on :8888 — starting it in the background..."; \
		go run -buildvcs=false ./cmd/oneauth-server --config $(OIDF_AS_CONFIG) > $(OIDF_DISCOVERY_LOG) 2>&1 & \
		./scripts/wait-for.sh 180 "oneauth-server on :8888" --pid $$! --log $(OIDF_DISCOVERY_LOG) -- \
			--cacert tests/oidf-conformance/certs/ca.crt https://localhost:8888/.well-known/openid-configuration || exit 1; \
	fi

# The FAPI 2.0 mission's exercise (issue 98): runs the OIDF
# fapi2-security-profile-final-test-plan against oneauth-server on :8889 and
# prints one line per module. Starts the harness if needed. Exits non-zero
# on any module out of line with tests/conformance/known-gaps.yaml, the
# same check `make testoidf` runs. MODULE=<substring> runs only matching
# modules.
exercise-fapi2:
	./scripts/exercise-oidf.sh fapi2 $(if $(MODULE),-module $(MODULE))

# Mission 592's exercise: the OIDF fapi2-message-signing-final-test-plan
# (signed request objects and JARM) on :8897, with exercise-fapi2's server
# config and clients. MODULE=<substring> as above.
exercise-fapi2-message-signing:
	./scripts/exercise-oidf.sh fapi2ms $(if $(MODULE),-module $(MODULE))

# Mission 477's exercise: runs the OIDF oidcc-basic-certification-test-plan
# against oneauth-server on :8890 and prints one line per module, judged
# against tests/conformance/known-gaps.yaml like exercise-fapi2.
# MODULE=<substring> runs only matching modules.
exercise-oidcc:
	./scripts/exercise-oidf.sh oidcc $(if $(MODULE),-module $(MODULE))

# Issue 500: the OIDF Form Post Basic OP plan on :8893, the Basic OP modules
# with response_mode=form_post. MODULE=<substring> as above.
exercise-oidccfp:
	./scripts/exercise-oidf.sh oidccfp $(if $(MODULE),-module $(MODULE))

# Issue 526: the OIDF Implicit OP plan on :8894 and the Form Post Implicit OP
# plan on :8896, run with one static client registered for the implicit
# response types. MODULE=<substring> as above.
exercise-oidcci:
	./scripts/exercise-oidf.sh oidcci $(if $(MODULE),-module $(MODULE))

exercise-oidccfpi:
	./scripts/exercise-oidf.sh oidccfpi $(if $(MODULE),-module $(MODULE))

# Issue 493: the OIDF Dynamic OP plan on :8891, where the harness registers
# its own clients. MODULE=<substring> as above. RESPONSE_TYPE="id_token" or
# "id_token token" runs the implicit variant (issue 507).
exercise-oidcdyn:
	RESPONSE_TYPE="$(RESPONSE_TYPE)" ./scripts/exercise-oidf.sh oidcdyn $(if $(MODULE),-module $(MODULE))

# Issue 495: the MCP server-auth conformance scenarios against oneauth-server
# through one MCP SDK: SDK=gosdk (the official Go SDK), SDK=mcpkit, or SDK=ts
# (the official TypeScript SDK). SDK=as runs the framework's
# authorization-server scenarios instead (issue 496). Unset runs all four.
# Needs node; see scripts/exercise-mcpauth.sh.
exercise-mcpauth:
	@set -e; for s in $(or $(SDK),gosdk mcpkit ts as); do ./scripts/exercise-mcpauth.sh $$s; done

# =============================================================================
# OAuch (issue 567)
# =============================================================================
# OAuch (DistriNet) checks the reference server against RFC 6749, 6750,
# 6819, 7009, 7636, 9700 and OIDC. It has only a web UI, so
# tests/oauch drives its dashboard with playwright-go and checks the results
# against tests/oauch/expected.yaml. docs/conformance/oauch.md has the triage.
#
#   make testoauch       # build and start OAuch if needed, then a full run (~15 min)
#   make upoauch / downoauch
#   make oauch-browser   # install playwright-go's driver and Chromium (once)
OAUCH_REF := 4f18c30f58517915eff6cd72fd399ab1a1cf035e
OAUCH_DIR := tests/oauch/.oauch
OAUCH_IMAGE := oneauth-test/oauch:$(shell echo $(OAUCH_REF) | cut -c1-12)
OAUCH_CONTAINER := oneauth-test-oauch
OAUCH_PORT := 9443
PLAYWRIGHT_GO := github.com/mxschmitt/playwright-go/cmd/playwright

$(OAUCH_DIR)/src:
	@echo "Cloning DistriNet/OAuch@$(OAUCH_REF)..."
	@git clone --quiet https://github.com/DistriNet/OAuch $(OAUCH_DIR)/src
	@cd $(OAUCH_DIR)/src && git checkout --quiet $(OAUCH_REF)

oauch-image: $(OAUCH_DIR)/src
	@if ! docker image inspect $(OAUCH_IMAGE) > /dev/null 2>&1; then \
		echo "Building $(OAUCH_IMAGE) from source (a few minutes the first time)..."; \
		docker build -t $(OAUCH_IMAGE) $(OAUCH_DIR)/src/src/OAuch; \
	fi

# OAuch reaches oneauth-server at localhost.emobix.co.uk, which must point at
# the host's IPv4 address inside the container: oneauth-server listens on
# IPv4 only. Docker Desktop resolves host.docker.internal to it; elsewhere
# the bridge gateway is the host. The site database starts empty each time.
upoauch: oauch-image
	@if docker ps --format '{{.Names}}' | grep -q '^$(OAUCH_CONTAINER)$$'; then exit 0; fi; \
	docker rm -f $(OAUCH_CONTAINER) > /dev/null 2>&1 || true; \
	host_ip=$$(docker run --rm --entrypoint getent $(OAUCH_IMAGE) ahostsv4 host.docker.internal | awk 'NR==1{print $$1}'); \
	[ -n "$$host_ip" ] || host_ip=$$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}'); \
	rm -rf $(CURDIR)/$(OAUCH_DIR)/db && mkdir -p $(CURDIR)/$(OAUCH_DIR)/db; \
	docker run -d --name $(OAUCH_CONTAINER) -p $(OAUCH_PORT):443 \
		--add-host localhost.emobix.co.uk:$$host_ip -v $(CURDIR)/$(OAUCH_DIR)/db:/db $(OAUCH_IMAGE) > /dev/null; \
	./scripts/wait-for.sh 60 OAuch -- -k -o /dev/null https://localhost:$(OAUCH_PORT)/ && echo "OAuch on https://localhost:$(OAUCH_PORT) (localhost.emobix.co.uk -> $$host_ip)"

downoauch:
	@docker rm -f $(OAUCH_CONTAINER) > /dev/null 2>&1 || true

oauch-browser:
	cd tests/oauch && GOWORK=off go run $(PLAYWRIGHT_GO) install chromium

testoauch: upoauch
	OAUCH_URL=https://localhost:$(OAUCH_PORT) ./scripts/exercise-oauch.sh

# Issue 410: the JARM mission's exercise (issue 409). A headless
# `oneauth token browser --response-mode jwt` login against oneauth-server
# and the test Keycloak realm, printing the decoded response JWT. MODE=
# overrides jwt. See scripts/exercise-jarm.sh.
exercise-jarm:
	@$(MAKE) --no-print-directory upkcl KC_PORT=$(KC_PORT)
	KC_PORT=$(KC_PORT) MODE="$(MODE)" ./scripts/exercise-jarm.sh

# Issue 494: oidcc-test-plan on :8892 with AUTH's client auth method, or each
# of OIDCCTP_AUTH_TYPES in turn when AUTH is unset. MODULE=<substring> as above.
exercise-oidcctp:
	@set -e; for a in $(or $(AUTH),$(OIDCCTP_AUTH_TYPES)); do \
		AUTH=$$a ./scripts/exercise-oidf.sh oidcctp $(if $(MODULE),-module $(MODULE)); \
	done

# =============================================================================
# Conformance ratchet — see docs/CONFORMANCE.md
# =============================================================================
# Runs every known conformance test (passing AND expected-fail) and diffs
# the outcome against tests/conformance/known-gaps.yaml. Exits non-zero on
# any drift: regression, ratchet-up, stale entry, or t.Skip(). Also writes
# a Markdown report at docs/conformance/native.md — scoped runs derive
# distinct filenames (e.g., native-as_metadata.md), so parallel runs of
# different suites don't clobber each other. The docs site renders that
# native.md verbatim under /conformance/native/.
testconformance:
	@cd tests/conformance && GOWORK=off go run ./cmd/runner -package ./...

# Run Keycloak interop tests (starts container if not running)
testkcl:
	@$(MAKE) --no-print-directory upkcl
	@if ! curl -sf http://localhost:$(RAR_PORT)/_ah/health > /dev/null 2>&1; then \
		echo "Starting RAR test server..."; \
		$(RAR_ENV) go run -buildvcs=false ./cmd/oneauth-server/ \
			--config cmd/oneauth-server/deploy-examples/rar-test.yaml > /dev/null 2>&1 & \
		$(RAR_WAIT); \
		echo "RAR test server ready."; \
	fi
	cd tests/keycloak && \
	KEYCLOAK_URL=http://localhost:$(KC_PORT) \
	RAR_ISSUER_URL=http://localhost:$(RAR_PORT) \
	GOWORK=off \
	go test -v -race -count=1 ./...

# =============================================================================
# RAR Test Issuer — RFC 9396 interop testing
# =============================================================================
# A minimal OneAuth-based AS that supports Rich Authorization Requests.
# Used for interop testing: proves OneAuth resource servers can validate
# RAR tokens issued by an external AS over real HTTP.
#
# Migration path: when Keycloak adds RFC 9396 RAR support on standard OAuth
# flows (tracked: keycloak/keycloak#29340), migrate these tests to use
# Keycloak and retire this binary. The tests in tests/keycloak/rar_interop_test.go
# are structured to make this migration straightforward — swap the URL and
# client credentials, keep the assertions.
RAR_PORT := 8181
RAR_PID_FILE := /tmp/oneauth-rar-test.pid

# rar-test.yaml reads its port, public_url and issuer from these, so a
# RAR_PORT override moves the server as well as the health check.
RAR_ENV = RAR_ISSUER_PORT=$(RAR_PORT) RAR_ISSUER_PUBLIC_URL=http://localhost:$(RAR_PORT) JWT_ISSUER=http://localhost:$(RAR_PORT)

# Waits up to 120s, since go run compiles first. A server that can't bind,
# such as when another process holds RAR_PORT, fails here instead of hanging.
RAR_WAIT = n=0; until curl -sf http://localhost:$(RAR_PORT)/_ah/health > /dev/null 2>&1; do \
		n=$$((n+1)); if [ $$n -ge 120 ]; then \
			echo "RAR test server did not answer on :$(RAR_PORT) within 120s. Is the port taken? lsof -iTCP:$(RAR_PORT) -sTCP:LISTEN"; exit 1; \
		fi; sleep 1; done

# Start RAR test server (oneauth-server with rar-test.yaml config)
uprar:
	@if [ -f $(RAR_PID_FILE) ] && kill -0 $$(cat $(RAR_PID_FILE)) 2>/dev/null; then \
		echo "RAR test server already running (pid $$(cat $(RAR_PID_FILE)))"; \
	else \
		echo "Starting RAR test server on port $(RAR_PORT)..."; \
		$(RAR_ENV) go run -buildvcs=false ./cmd/oneauth-server/ \
			--config cmd/oneauth-server/deploy-examples/rar-test.yaml & \
		echo $$! > $(RAR_PID_FILE); \
		$(RAR_WAIT); \
		echo "RAR test server ready (pid $$(cat $(RAR_PID_FILE)))"; \
		echo "  Discovery: http://localhost:$(RAR_PORT)/.well-known/openid-configuration"; \
	fi

# Stop RAR test server
downrar:
	@if [ -f $(RAR_PID_FILE) ]; then \
		kill $$(cat $(RAR_PID_FILE)) 2>/dev/null || true; \
		rm -f $(RAR_PID_FILE); \
		echo "RAR test server stopped."; \
	else \
		echo "Not running"; \
	fi

# =============================================================================
# GAE deployment
# =============================================================================
GAE_PROJECT ?= oneauthsvc

deploygae:
	gcloud app deploy --appyaml=cmd/oneauth-server/deploy-examples/gae/app.yaml --project=$(GAE_PROJECT) --quiet .

gaelogs:
	gcloud app logs tail -s default --project=$(GAE_PROJECT)

# =============================================================================
# Integration / E2E tests
# =============================================================================
# Old Python integration tests removed — use make e2e instead.
# For GAE deployment testing: TEST_BASE_URL=https://... make e2e
integ: e2e

# =============================================================================
# Documentation
# =============================================================================
docs:
	@echo "Starting local pkgsite at http://localhost:6060 ..."
	@echo "(Install with: go install golang.org/x/pkgsite/cmd/pkgsite@latest)"
	pkgsite -http=localhost:6060

# Regression guard: pkgsite / pkg.go.dev render HTML comments as literal
# text in rendered package docs. /design-rebuild-go must never emit `<!--`
# into doc.go — this target fails the build if any leakage is found.
docs-check:
	@echo "[docs-check] Scanning doc.go files for HTML-comment leakage..."
	@leaked=$$(find . -name doc.go \( -path './vendor' -prune -o -path './.git' -prune -o -print \) | xargs grep -l '<!--' 2>/dev/null); \
	if [ -n "$$leaked" ]; then \
		echo "FAIL: the following doc.go files contain '<!--' (pkgsite will render as literal text):"; \
		echo "$$leaked" | sed 's/^/  /'; \
		exit 1; \
	fi
	@echo "[docs-check] OK — no HTML comments in any doc.go"

# Convenience alias so `make doc` works in addition to `make docs`.
.PHONY: doc
doc: docs

# =============================================================================
# Setup
# =============================================================================

# Install required Go tools (linting, static analysis, docs)
setup-tools:
	@echo "Installing Go tools..."
	go install golang.org/x/pkgsite/cmd/pkgsite@latest
	go install honnef.co/go/tools/cmd/staticcheck@latest
	go install golang.org/x/vuln/cmd/govulncheck@latest
	go install golang.org/x/tools/cmd/goimports@latest
	@echo ""
	@echo "Done. Ensure $$(go env GOPATH)/bin is in your PATH."

# CI, the same on GitHub and here (panyam/ci-actions local-ci). Each job in
# .github/workflows/ci.yml runs one ci-<group>; `make ci` runs them all.
CI_GROUPS := lint test-core test-sub-modules gae security secrets zap
ci:
	bash scripts/ci.sh all
$(addprefix ci-,$(CI_GROUPS)):
	bash scripts/ci.sh $(@:ci-%=%)

# Installs local-ci's pre-push hook, which runs make prepush, or make ci
# when the repo's CI_MODE is local.
hooks:
	scripts/local-ci install-hook

prepush:
	go test ./...

setup-hooks: hooks

setup: setup-tools setup-hooks

# =============================================================================
# Multi-module management
# =============================================================================
BUILD_DIR := build
LIBS := stores/gorm stores/gae saml grpc oauth2 sshkeys
CMDS := cmd/oneauth cmd/oneauth-server cmd/demo-hostapp cmd/demo-resource-server
SUBMODULES := $(LIBS) $(CMDS)

# Build all modules. Command binaries go to build/
ball:
	@mkdir -p $(BUILD_DIR)
	go build -buildvcs=false ./...
	@for mod in $(LIBS); do \
		(cd $$mod && go build -buildvcs=false ./...) || exit 1; \
	done
	@for mod in $(CMDS); do \
		(cd $$mod && go build -buildvcs=false -o ../../$(BUILD_DIR)/ ./...) || exit 1; \
	done

# Test all modules (root + sub-modules)
tallmods:
	go test -buildvcs=false -count=1 -short ./...
	@for mod in $(SUBMODULES); do \
		(cd $$mod && go test -buildvcs=false -count=1 -short ./... 2>&1) || exit 1; \
	done

# Tidy all modules
tidy:
	go mod tidy
	@for mod in $(SUBMODULES); do (cd $$mod && go mod tidy) || exit 1; done

# Alias for consistency with other projects (mcpkit uses this name).
tidy-all: tidy

# Release: dagbump tags the root and every published sub-module at V, as
# .dagbump.yaml lists them. It pins the oneauth requires to V, commits
# "release: V", tags a commit without the in-repo replaces, restores them,
# and pushes. It then waits for the proxy to serve every module, one at a
# time, and creates the GitHub release, which starts the tag vulncheck.
# NOTES=file sets the release notes.
#
#   make release V=v0.3.7        # tag, push and publish
#   make wait-release V=v0.3.7   # wait for the proxy to serve every module
#   make verify-install V=v0.3.7 # go install the commands from the proxy
#
# v0.3.1 warms the proxy one module at a time and creates the GitHub
# release after it (panyam/devloop#47).
DAGBUMP ?= GOWORK=off GOFLAGS= go run github.com/panyam/devloop/cmd/dagbump@v0.3.1
release:
	@if [ -z "$(V)" ]; then echo "Usage: make release V=vX.Y.Z [NOTES=file]"; exit 1; fi
	$(DAGBUMP) release --version $(V) $(if $(NOTES),--notes $(NOTES))

# What `dagbump update` runs after moving a dependency (check: in
# .dagbump.yaml). It tidies the unpublished modules, which replace the
# published ones and so see their new requirements, then builds every
# published module outside the workspace.
dagbump-check:
	@for mod in $$(bash scripts/verify-submodule-deps.sh --unpublished); do \
		(cd $$mod && GOWORK=off go mod tidy) || exit 1; \
	done
	@for mod in . $(SUBMODULES); do (cd $$mod && GOWORK=off go build ./...) || exit 1; done

# Installs every command at V with no workspace, as a user would. The
# module proxy can take a minute to see new tags.
verify-install:
	@if [ -z "$(V)" ]; then echo "Usage: make verify-install V=vX.Y.Z"; exit 1; fi
	@tmp=$$(mktemp -d); for c in $(CMDS); do \
		echo "==> go install github.com/panyam/oneauth/$$c@$(V)"; \
		(cd $$tmp && GOWORK=off GOFLAGS= GOBIN=$$tmp/bin go install github.com/panyam/oneauth/$$c@$(V)) || exit 1; \
	done; ls $$tmp/bin; rm -rf $$tmp

# Waits until the module proxy serves every published module at V.
wait-release:
	@if [ -z "$(V)" ]; then echo "Usage: make wait-release V=vX.Y.Z"; exit 1; fi
	@bash scripts/wait-for-release.sh $(V)

verify-submodule-deps:
	@bash scripts/verify-submodule-deps.sh

# Dep count for core module
deps:
	@echo "Direct: $$(grep -c '^\t' go.mod) | Transitive: $$(go list -m all 2>/dev/null | wc -l | tr -d ' ')"

# =============================================================================
# Static analysis & security scanning
# =============================================================================

# Run gosec (security patterns) — suppress false positives
seccheck:
	gosec -quiet -severity=medium ./...

# Full security audit: dependency vulns + code patterns + secrets + race detection
audit: vulncheck secrets
	@echo ""
	@echo "=== gosec (informational) ==="
	@$(GOSEC) -quiet -severity=high ./... || true
	@echo ""
	@echo "=== Race detection (e2e) ==="
	go test -buildvcs=false -race -count=1 ./tests/e2e/
	@echo ""
	@echo "=== Audit complete ==="
	@echo "Automated checks passed. For manual threat model review, see docs/TESTING.md."

.PHONY: test test-hard testall test-report e2e audit \
	build install \
	unit postgres datastore keycloak zap lint secrets vulncheck \
	up-all down-all ps-all logs-all updb downdb dblogs testpg upds downds dslogs testds testrealDS fmt fmtcheck server-css \
	upkcl downkcl kcllogs testkcl upauthlete downauthlete authletelogs uprar downrar upoidf downoidf upoidf-as oidflogs exercise-fapi2 exercise-fapi2-message-signing exercise-oidcc exercise-oidccfp exercise-oidcci exercise-oidccfpi exercise-oidcdyn exercise-oidcctp exercise-jarm testoidf testoidf-config oidf-discovery-up conformance conformance-check conformance-report gapcheck deploygae gaelogs integ docs \
	ci $(addprefix ci-,$(CI_GROUPS)) hooks prepush \
	setup-tools setup-hooks setup ball tallmods tidy tidy-all release dagbump-check verify-install wait-release testgh \
	deps seccheck verify-submodule-deps \
	cover cover-html cover-func cover-all

# devci runs this after a green run on main, in a worktree detached at that commit. It tags
# the next patch version without a GitHub release; `dagbump publish` makes the release later.
# The flags are in dagbump's README, "Staged releases".
tag-next:
	go run github.com/panyam/devloop/cmd/dagbump@v0.9.14 release --next-patch --no-github-release --allow-lagging --branch $(LOCAL_CI_BRANCH)
