# Antigravity Guard (agy-guard) — Top-Level Makefile (v1.2.0)
# Author: Professor Ash (ash@keyexchange.org)
# License: Apache-2.0

SHELL := /bin/bash
PYTHON := PYTHONDONTWRITEBYTECODE=1 python3 -B
PODMAN ?= podman
RUST_IMAGE ?= docker.io/library/rust:1.99.1-trixie
CARGO_CACHE_VOL ?= agy-guard-cargo-cache
CARGO_BUILD_JOBS ?= 3
LOG_DIR ?= $(CURDIR)/var/verify_logs
QUALITY_SCRIPTS_DIR ?=

PODMAN_RUST := $(PODMAN) run --rm \
	-v "$(CURDIR)/rust:/workspace" \
	-v "$(CARGO_CACHE_VOL):/usr/local/cargo/registry" \
	-w /workspace \
	-e CARGO_BUILD_JOBS=$(CARGO_BUILD_JOBS) \
	$(RUST_IMAGE)

.PHONY: help run run-python run-rust sync sync-check web-install web-build web-test web-cov \
        py-test py-cov py-lint py-bench \
        rust-fmt rust-clippy rust-build rust-test rust-cov rust-audit rust-deny rust-check \
        rust-podman-all rust-darwin-dylib \
        conformance shellcheck security-check oss-check \
        scan-fixtures plain-copy truth-check verify-all clean

help:
	@echo "Antigravity Guard v$$(cat VERSION) targets:"
	@echo "  run              Single-command launch (auto-selects edition; pass RUN_ARGS=...)"
	@echo "  run-python       Single-command launch of Python edition (pass RUN_ARGS=...)"
	@echo "  run-rust         Single-command launch of Rust edition (pass RUN_ARGS=...)"
	@echo "  sync             Mirror contracts/ and web/dist/ into python/ and rust/"
	@echo "  sync-check       Verify SHA-256 parity of mirrored contracts and web assets"
	@echo "  web-build        Type-check and compile Vanilla TS UI into web/dist/"
	@echo "  web-test         Run Vanilla TS unit tests"
	@echo "  web-cov          Run Vanilla TS tests with line/branch/function coverage"
	@echo "  py-test          Run Python test suite"
	@echo "  py-cov           Run Python test suite with coverage report"
	@echo "  py-bench         Run Python storage write-amplification benchmark"
	@echo "  rust-check       Run Rust fmt, clippy, and tests natively"
	@echo "  rust-podman-all  Run Rust fmt, clippy, test, audit, deny, cov in Podman"
	@echo "  rust-darwin-dylib Build zero-dep macOS IOKit/libproc cdylib on Darwin"
	@echo "  conformance      Run cross-edition HTTP/SSE/security/SQLite parity suite"
	@echo "  shellcheck       Lint all launcher shell scripts with shellcheck"
	@echo "  security-check   Run static security invariant checks"
	@echo "  oss-check        Run public-repo hygiene and SemVer lockstep checks"
	@echo "  verify-all       Run sync-check, web, python, security, and oss checks"

run:
	./run.sh $(RUN_ARGS)

run-python:
	./run-python.sh $(RUN_ARGS)

run-rust:
	./run-rust.sh $(RUN_ARGS)

sync:
	$(PYTHON) scripts/sync_assets.py

sync-check:
	$(PYTHON) scripts/sync_assets.py --check

web-install:
	cd web && npm install --no-audit --no-fund --no-package-lock

web-build:
	cd web && npm run build

web-test:
	cd web && npm test

web-cov:
	cd web && npm run test:coverage

py-test:
	cd python && $(PYTHON) -m pytest -q

py-cov:
	cd python && $(PYTHON) -m pytest --cov=agy_guard --cov-report=term-missing --cov-fail-under=100

py-lint:
	$(PODMAN) run --rm -v "$(CURDIR)/python:/w" -w /w ghcr.io/astral-sh/ruff:0.9.6 check agy_guard

py-bench:
	cd python && $(PYTHON) -m agy_guard bench-storage --samples 300 --json

rust-fmt:
	cd rust && cargo fmt --all -- --check

rust-clippy:
	cd rust && cargo clippy -j $(CARGO_BUILD_JOBS) --workspace --all-targets -- -D warnings

rust-build:
	cd rust && cargo build -j $(CARGO_BUILD_JOBS) --release --bin agy-guard

rust-test:
	cd rust && cargo test -j $(CARGO_BUILD_JOBS) --workspace

rust-cov:
	cd rust && cargo llvm-cov --workspace --summary-only

rust-audit:
	cd rust && cargo audit

rust-deny:
	cd rust && cargo deny check

rust-check: rust-fmt rust-clippy rust-test

rust-podman-all:
	@mkdir -p "$(LOG_DIR)"
	$(PODMAN_RUST) cargo fmt --all -- --check > "$(LOG_DIR)/rust_fmt.txt" 2>&1
	$(PODMAN_RUST) cargo clippy --workspace --all-targets -- -D warnings > "$(LOG_DIR)/rust_clippy.txt" 2>&1
	$(PODMAN_RUST) cargo test --workspace > "$(LOG_DIR)/rust_test.txt" 2>&1
	$(PODMAN_RUST) cargo llvm-cov --workspace --summary-only > "$(LOG_DIR)/rust_cov.txt" 2>&1
	$(PODMAN_RUST) cargo audit > "$(LOG_DIR)/rust_audit.txt" 2>&1
	$(PODMAN_RUST) cargo deny check > "$(LOG_DIR)/rust_deny.txt" 2>&1
	$(PODMAN_RUST) cargo build --release --bin agy-guard > "$(LOG_DIR)/rust_build.txt" 2>&1
	@echo "Rust Podman checks passed. Logs in $(LOG_DIR)"

rust-darwin-dylib:
	$(PYTHON) scripts/verify_darwin_cdylib.py --json

conformance:
	$(PYTHON) contracts/conformance/test_conformance.py $(CONFORMANCE_ARGS)

shellcheck:
	$(PODMAN) run --rm -v "$(CURDIR):/mnt:ro" -w /mnt docker.io/koalaman/shellcheck:stable run.sh run-python.sh run-rust.sh python/run.sh rust/run.sh

security-check:
	$(PYTHON) scripts/security_audit_check.py --root "$(CURDIR)"

oss-check:
	$(PYTHON) scripts/oss_hygiene_check.py --root "$(CURDIR)" $(OSS_ARGS)

scan-fixtures:
	@test -n "$(QUALITY_SCRIPTS_DIR)" && test -f "$(QUALITY_SCRIPTS_DIR)/scan_fixtures.py" || { echo "Set QUALITY_SCRIPTS_DIR to run scan-fixtures." >&2; exit 2; }
	@mkdir -p "$(LOG_DIR)"
	$(PYTHON) "$(QUALITY_SCRIPTS_DIR)/scan_fixtures.py" web/src web/public python/agy_guard contracts docs README.md python/README.md rust/README.md \
		--json "$(LOG_DIR)/scan_fixtures.json" > "$(LOG_DIR)/scan_fixtures.txt" 2>&1

plain-copy:
	@test -n "$(QUALITY_SCRIPTS_DIR)" && test -f "$(QUALITY_SCRIPTS_DIR)/check_plain_copy.py" || { echo "Set QUALITY_SCRIPTS_DIR to run plain-copy." >&2; exit 2; }
	@mkdir -p "$(LOG_DIR)"
	$(PYTHON) "$(QUALITY_SCRIPTS_DIR)/check_plain_copy.py" README.md SECURITY.md CONTRIBUTING.md CODE_OF_CONDUCT.md CHANGELOG.md docs/ contracts/CONTRACT.md python/README.md rust/README.md web/public web/dist/js \
		> "$(LOG_DIR)/plain_copy.txt" 2>&1

truth-check:
	@test -n "$(QUALITY_SCRIPTS_DIR)" && test -f "$(QUALITY_SCRIPTS_DIR)/verify_truth_controls.py" || { echo "Set QUALITY_SCRIPTS_DIR to run truth-check." >&2; exit 2; }
	@mkdir -p "$(LOG_DIR)"
	$(PYTHON) "$(QUALITY_SCRIPTS_DIR)/verify_truth_controls.py" --root "$(CURDIR)" --require-docs \
		> "$(LOG_DIR)/verify_truth_controls.txt" 2>&1

verify-all: web-build sync-check web-cov py-cov shellcheck security-check oss-check

clean:
	rm -rf var/ python/.pytest_cache python/.coverage python/htmlcov web/coverage
	find . -name ".DS_Store" -not -path "./.git/*" -not -path "./.jj/*" -delete
	find . -type d -name "__pycache__" -not -path "./.git/*" -not -path "./.jj/*" -exec rm -rf {} +
