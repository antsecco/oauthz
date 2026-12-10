# Shorthands for building, testing and packaging oauthz. `make help` lists them.

SHELL := bash
.DEFAULT_GOAL := help

CARGO        ?= cargo
NPM          ?= npm
DOCKER       ?= docker
HELM         ?= helm
GO           ?= go
IMAGE        ?= oauthz
TAG          ?= dev
CHART        := charts/oauthz
DIST         := dist
VERSION      := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
TARGET       ?= $(shell rustc -vV 2>/dev/null | sed -n 's/^host: //p')

# The HTTP tests need a Postgres server (they create throwaway databases).
OAUTHZ_TEST_DATABASE_URL ?= postgres://oauthz:oauthz@localhost:5432/postgres
export OAUTHZ_TEST_DATABASE_URL

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

## --- Development -------------------------------------------------------------

.PHONY: dev-deps
dev-deps: ## Start Postgres and Redis (docker compose)
	$(DOCKER) compose up -d

.PHONY: build
build: ## Debug build of the server
	$(CARGO) build -p oauthz-server

.PHONY: release
release: ## Optimised build of the server (target/release/oauthz)
	$(CARGO) build --release --locked -p oauthz-server

.PHONY: ui
ui: ## Install UI dependencies and build the hosted UI (ui/dist)
	cd ui && $(NPM) ci --no-audit --no-fund && $(NPM) run build

.PHONY: ui-dev
ui-dev: ## Vite dev server for the UI (proxies to :8080)
	cd ui && $(NPM) run dev

.PHONY: run
run: ## Run the server with the development environment
	set -a && . examples/env/development.env && set +a && $(CARGO) run -p oauthz-server

## --- Quality -----------------------------------------------------------------

.PHONY: fmt
fmt: ## Format Rust code
	$(CARGO) fmt --all

.PHONY: sdk-deps
sdk-deps: ## Install the TypeScript SDK's dependencies (npm ci)
	cd sdk/typescript && $(NPM) ci --no-audit --no-fund

.PHONY: lint
lint: sdk-deps ## fmt check, clippy, OpenAPI freshness, UI lint (oxlint) and type check
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings
	python3 scripts/gen-openapi.py --check
	python3 scripts/gen-sdk.py --check
	cd ui && npm run lint && npx tsc --noEmit -p .
	cd sdk/typescript && npm run lint && npm run typecheck
	cd terraform && test -z "$$(gofmt -l .)" && $(GO) vet ./...

.PHONY: openapi
openapi: ## Regenerate the OpenAPI document from the router, and the SDK's operations from it
	python3 scripts/gen-openapi.py
	python3 scripts/gen-sdk.py

.PHONY: sdk
sdk: sdk-deps ## TypeScript SDK: tests (fail below 100% coverage) and build (sdk/typescript/dist)
	cd sdk/typescript && $(NPM) test && $(NPM) run build

.PHONY: terraform
terraform: ## Terraform provider: tests (fail below 100% coverage) and build
	cd terraform && $(GO) test -count=1 -coverprofile=cover.out ./... \
	  && $(GO) tool cover -func=cover.out | awk '/^total:/ { sub("%", "", $$3); if ($$3 + 0 < 100) { print "coverage below 100%"; exit 1 } }' \
	  && $(GO) build -o terraform-provider-oauthz .

.PHONY: test
test: ## Workspace tests (OAUTHZ_TEST_DATABASE_URL, optional OAUTHZ_TEST_REDIS_URL)
	$(CARGO) test --workspace --locked

.PHONY: test-cached
test-cached: ## HTTP tests with in-process caches on
	OAUTHZ_TEST_CACHE_TTL_SECS=10 $(CARGO) test -p oauthz-server --test http --locked

.PHONY: coverage
coverage: ## Rust coverage of unit and integration tests (cargo llvm-cov; fails below .coverage-min)
	$(CARGO) llvm-cov clean --workspace
	$(CARGO) llvm-cov --no-report --workspace --locked
	OAUTHZ_TEST_CACHE_TTL_SECS=10 $(CARGO) llvm-cov --no-report -p oauthz-server --test http --locked
	$(CARGO) llvm-cov report --json --summary-only --output-path coverage.json
	$(CARGO) llvm-cov report --html --output-dir coverage-html
	python3 scripts/coverage.py coverage.json --min "$$(cat .coverage-min)"

.PHONY: e2e
e2e: ui ## Browser tests (Playwright) against a fresh server
	scripts/e2e.sh

.PHONY: audit
audit: ## Dependency advisories and licences (cargo audit, cargo deny, npm audit)
	$(CARGO) audit
	$(CARGO) deny check
	cd ui && $(NPM) audit --omit=dev --audit-level=high
	cd sdk/typescript && $(NPM) audit --audit-level=high

.PHONY: kani
kani: ## Formal verification harnesses
	$(CARGO) kani -p oauthz-logic
	$(CARGO) kani -p oauthz-zid

.PHONY: check
check: lint test sdk terraform ## Everything to run before a commit

## --- Packaging ---------------------------------------------------------------

.PHONY: image
image: ## Container image ($(IMAGE):$(TAG))
	$(DOCKER) build -t $(IMAGE):$(TAG) .

.PHONY: package
package: release ui ## Tarball of the binary, UI and examples in dist/
	@mkdir -p $(DIST)/oauthz-$(VERSION)-$(TARGET)
	cp target/release/oauthz $(DIST)/oauthz-$(VERSION)-$(TARGET)/
	cp -r ui/dist $(DIST)/oauthz-$(VERSION)-$(TARGET)/ui
	cp -r examples README.md LICENSE $(DIST)/oauthz-$(VERSION)-$(TARGET)/
	tar -C $(DIST) -czf $(DIST)/oauthz-$(VERSION)-$(TARGET).tar.gz oauthz-$(VERSION)-$(TARGET)
	@echo "$(DIST)/oauthz-$(VERSION)-$(TARGET).tar.gz"

.PHONY: helm-lint
helm-lint: ## Lint the chart and render it with and without values
	$(HELM) lint $(CHART) --set mtls.enabled=false --set pqc.mode=loose
	$(HELM) lint $(CHART) -f $(CHART)/ci/full-values.yaml
	$(HELM) lint $(CHART) -f $(CHART)/ci/tls-values.yaml
	$(HELM) template oauthz $(CHART) --set mtls.enabled=false --set pqc.mode=loose > /dev/null
	$(HELM) template oauthz $(CHART) -f $(CHART)/ci/full-values.yaml > /dev/null

.PHONY: helm-package
helm-package: ## Package the chart into dist/
	@mkdir -p $(DIST)
	$(HELM) package $(CHART) -d $(DIST)

.PHONY: dist
dist: package helm-package ## Binary tarball and chart

.PHONY: minimal
minimal: ## Image and binary built with Minimal (minimal.dev) in dist/minimal/
	scripts/minimal-build.sh

.PHONY: set-version
set-version: ## Set the release version everywhere (make set-version V=0.1.0-alpha.2)
	scripts/set-version.sh $(V)

.PHONY: clean
clean: ## Remove build outputs
	$(CARGO) clean
	rm -rf ui/dist $(DIST) target/e2e
