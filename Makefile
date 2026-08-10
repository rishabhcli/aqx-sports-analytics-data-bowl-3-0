SHELL := /bin/sh
.DEFAULT_GOAL := verify-all
.DELETE_ON_ERROR:
.NOTPARALLEL:

TOOLCHAIN := ./scripts/toolchain.sh
UV := $(TOOLCHAIN) uv
UV_RUN := $(UV) run --locked
PNPM := $(TOOLCHAIN) pnpm
PYTHON_SEED := 20260809
PYTHON_ENV := TMPDIR=$(CURDIR)/.dev/tmp PYTHONHASHSEED=$(PYTHON_SEED) HYPOTHESIS_SEED=$(PYTHON_SEED)
PLAYWRIGHT_ENV := PLAYWRIGHT_BROWSERS_PATH=$(CURDIR)/.dev/cache/ms-playwright
DEV := ./.venv/bin/python scripts/dev.py

.PHONY: FORCE bootstrap build build-python build-web check dependency-audit dependency-preflight \
	dev-contract dev-down dev-e2e-prepare dev-e2e-server dev-health dev-preflight dev-up \
	evidence-check evidence-manifest eval format format-check format-write full-verify lint \
	release-check run-local test test-e2e test-integration toolchain-check \
	typecheck verify-all

# An always-out-of-date prerequisite. GNU Make 3.81 refuses `.PHONY: dev:up` as a
# parse error and treats `.PHONY: dev\:up` as a differently named target, so the
# public colon-form entry points below cannot be marked phony directly.
FORCE:

toolchain-check:
	$(TOOLCHAIN) verify

dependency-preflight:
	$(TOOLCHAIN) python scripts/dependency_audit.py --preflight

bootstrap: dependency-preflight toolchain-check
	mkdir -p .dev/cache .dev/logs .dev/pids .dev/pw-profile .dev/tmp
	$(UV) sync --locked --all-groups --no-install-project
	$(UV) sync --locked --all-groups --no-build-isolation
	$(PNPM) install --frozen-lockfile

format: format-write

format-write: bootstrap
	$(UV_RUN) ruff format .
	$(PNPM) --dir apps/web format

format-check: bootstrap
	$(UV_RUN) ruff format --check .
	$(PNPM) --dir apps/web format:check

lint: bootstrap
	$(UV_RUN) ruff check .
	$(PYTHON_ENV) $(UV_RUN) pytest -q tests/architecture
	$(PNPM) --dir apps/web lint

typecheck: bootstrap
	$(UV_RUN) mypy .
	$(PNPM) --dir apps/web typecheck

test: bootstrap
	$(PYTHON_ENV) $(UV_RUN) pytest
	$(PNPM) --dir apps/web test

build-python: bootstrap
	rm -rf dist
	$(UV) lock --check
	$(UV) build --no-build-isolation --no-sources

build-web: bootstrap
	rm -rf apps/web/dist
	$(PNPM) --dir apps/web build

build: build-python build-web

check: format-check lint typecheck

evidence-manifest: bootstrap
	$(UV_RUN) python scripts/generate_evidence_manifest.py

evidence-check: bootstrap
	$(UV_RUN) python scripts/generate_evidence_manifest.py --check
	$(UV_RUN) python -c 'from pathlib import Path; from scripts.evidence_server import validate_manifest; manifest = validate_manifest(Path("evidence")); print(f"[ok] evidence manifest: {len(manifest.artifacts)} registered artifact(s)")'

dependency-audit: bootstrap
	$(UV_RUN) python scripts/dependency_audit.py --check
	mkdir -p .dev/tmp
	$(UV) export --locked --all-groups --no-emit-project --format requirements-txt > .dev/tmp/python-audit-requirements.txt
	$(UV_RUN) pip-audit --disable-pip --requirement .dev/tmp/python-audit-requirements.txt --progress-spinner off
	$(PNPM) audit --audit-level=low

dev-preflight: bootstrap
	$(DEV) preflight

dev-e2e-prepare: build-web evidence-check

dev-e2e-server: dev-e2e-prepare
	$(DEV) up

dev-up: dev-e2e-server

dev-health: bootstrap
	$(DEV) health

dev-down:
	@test -x ./.venv/bin/python || { printf '%s\n' '[error] repository Python is unavailable; cannot run owned teardown' >&2; exit 1; }
	$(DEV) down

# Public colon-form entry points. GNU Make 3.81 unescapes `\:` only in the target
# field: the same text in a prerequisite list names a *different* target, so a
# `dev\:up: dev\:e2e-server` rule reports success without running anything. Each
# public alias therefore carries its own recipe and delegates by recursive make.
dev\:preflight: FORCE
	@$(MAKE) --no-print-directory dev-preflight

dev\:e2e-prepare: FORCE
	@$(MAKE) --no-print-directory dev-e2e-prepare

dev\:e2e-server: FORCE
	@$(MAKE) --no-print-directory dev-e2e-server

dev\:up: FORCE
	@$(MAKE) --no-print-directory dev-up

dev\:health: FORCE
	@$(MAKE) --no-print-directory dev-health

dev\:down: FORCE
	@$(MAKE) --no-print-directory dev-down

run-local: dev-up
	@printf '%s\n' \
		'[ok] API: http://127.0.0.1:4130' \
		'[ok] viewer: http://127.0.0.1:4131' \
		'[ok] production-build harness: http://127.0.0.1:4132' \
		'[ok] evidence: http://127.0.0.1:4133'

dev-contract: build evidence-check
	@set -eu; \
		status=0; \
		token=.dev/tmp/dev-contract-owner-$$$$.json; \
		cleanup() { \
			trap - EXIT HUP INT TERM; \
			if [ -f "$$token" ]; then \
				if $(DEV) down --ownership-token "$$token"; then :; else \
					cleanup_status=$$?; \
					printf '%s\n' '[error] dev-contract cleanup failed' >&2; \
					if [ "$$status" -eq 0 ]; then status=$$cleanup_status; fi; \
				fi; \
			fi; \
			exit "$$status"; \
		}; \
		trap 'status=$$?; cleanup' EXIT; \
		trap 'status=130; cleanup' HUP INT TERM; \
		$(DEV) preflight; \
		$(DEV) up --ownership-token "$$token"; \
		$(DEV) health

test-integration: dev-contract

# The Playwright `webServer` entry is the single owner of the service lifecycle
# for this gate (GOAL.md 0A.4). Starting the same services here as well produced
# two owners of ports 4130-4133, so this target only preflights, installs the
# admitted browsers, and hands the lifecycle to Playwright. The trailing
# teardown is a leak guard, not the primary stop path.
test-e2e: dev-e2e-prepare
	@set -eu; \
		status=0; \
		cleanup() { \
			trap - EXIT HUP INT TERM; \
			if $(DEV) down --timeout 5; then :; else \
				cleanup_status=$$?; \
				printf '%s\n' '[error] E2E leak guard could not stop owned services' >&2; \
				if [ "$$status" -eq 0 ]; then status=$$cleanup_status; fi; \
			fi; \
			exit "$$status"; \
		}; \
		trap 'status=$$?; cleanup' EXIT; \
		trap 'status=130; cleanup' HUP INT TERM; \
		$(DEV) preflight; \
		$(PLAYWRIGHT_ENV) ./.venv/bin/python scripts/install_playwright_browsers.py; \
		session_id="$$(./.venv/bin/python -c 'import uuid; print(uuid.uuid4())')"; \
		AQX_PLAYWRIGHT_SESSION_ID="$$session_id" \
			$(PLAYWRIGHT_ENV) $(PNPM) --dir apps/web test:e2e

verify-all: bootstrap format-check lint typecheck test build dependency-audit test-integration test-e2e evidence-check
	@printf '%s\n' '[ok] verify-all: configured format, lint, type, test, build, dependency, lifecycle, browser, and evidence gates passed'

full-verify: verify-all

eval:
	@printf '%s\n' '[error] domain evaluation is unavailable until Tier 1-6 contracts exist' >&2
	@exit 1

release-check: verify-all eval
