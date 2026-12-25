# Root Makefile for Cerberus SSH Certificate Authority

# Modules to iterate over for cross-cutting commands (upgrade-deps, etc.).
# This list mirrors the matrix in .github/workflows/go.yml — keep it in sync
# when adding a new go.mod.
GO_MODULES := . ssh-cert-api ssh-cert-signer

# Version stamped into each binary's -V flag output; single source of truth is
# the top-level VERSION file.
VERSION := $(shell cat VERSION)
LDFLAGS_VERSION = -ldflags="-X github.com/pkilar/cerberus/version.Version=$(VERSION)"

# Default target
all: build

# Build both services
build:
	@echo "Building ssh-cert-api..."
	$(MAKE) -C ssh-cert-api build
	@echo "Building ssh-cert-signer..."
	$(MAKE) -C ssh-cert-signer build

session:
	@mkdir -p bin
	go build -o bin/cerberus-session ./cmd/cerberus-session

# Build the stress-testing CLI (cerberus-stress)
stress:
	@echo "Building cerberus-stress..."
	@mkdir -p bin
	go build $(LDFLAGS_VERSION) -o bin/cerberus-stress ./cmd/cerberus-stress
	@echo "  -> bin/cerberus-stress"

# Build the vsock-connect detective control (docs/vsock-connect-detection.md).
# CGO_ENABLED=0: the eBPF object is a prebuilt, architecture-portable blob
# embedded via go:embed (vsockwatch/ebpf/src/vsock_connect.bpf.o) — see
# vsock-watch-bpf below to regenerate it from source.
vsock-watch:
	@echo "Building cerberus-vsock-watch..."
	@mkdir -p bin
	CGO_ENABLED=0 go build $(LDFLAGS_VERSION) -o bin/cerberus-vsock-watch ./cmd/cerberus-vsock-watch
	@echo "  -> bin/cerberus-vsock-watch"

# --- eBPF objects: build recipe and provenance --------------------------------
#
# vsockwatch/ebpf/src/*.bpf.o are committed and go:embed'd, so the repository
# must be able to prove each one is what its .c source produces. Two things make
# that checkable (see vsock-watch-bpf-check below):
#   * The recipe is deterministic. -fdebug-prefix-map=<src dir>=. keeps the build
#     directory out of the BTF line info (the one place an absolute path
#     survives), and `llvm-strip -g` drops the DWARF -- cilium/ebpf only reads
#     BTF, and DWARF would pull in host-specific header paths. With those two,
#     the same clang on any directory or distro emits byte-identical objects.
#   * The compiler is pinned: BPF_CLANG_VERSION is the clang whose output the
#     committed objects are built with, and the CI job (bpf-objects in
#     .github/workflows/go.yml) installs exactly that. A different clang version
#     can legitimately emit different bytes; the check then fails naming both
#     versions instead of guessing.
# The enclave CID/port are NOT in the C sources: the Go loader rewrites them from
# the constants package (vsockwatch/ebpf/constants.go), so there is nothing here
# to keep in sync with it.
BPF_CLANG ?= clang
BPF_LLVM_STRIP ?= llvm-strip
BPF_LLVM_OBJDUMP ?= llvm-objdump
BPF_CLANG_VERSION := 18.1.3
BPF_SRC_DIR := vsockwatch/ebpf/src
BPF_OBJECTS := vsock_connect vsock_lsm

# bpf_build builds $(1).c into $(2)/$(1).bpf.o. Requires clang with a BPF target
# and the host libc's UAPI headers (linux/bpf.h, linux/types.h) -- no libbpf-dev,
# no kernel BTF/vmlinux.h, no bpftool: see vsock_connect.c's header comment for
# why these programs avoid CO-RE. The result is eBPF bytecode (a virtual ISA),
# portable across x86_64/aarch64 hosts without a per-arch build. It runs in a
# subshell so its `cd` does not leak into the caller: vsock-watch-bpf-check calls
# it in a loop and then compares against paths relative to the repository root.
define bpf_build
(cd $(BPF_SRC_DIR) && $(BPF_CLANG) -target bpf -O2 -g -Wall -Wextra \
	-fdebug-prefix-map="$$(pwd)"=. \
	$$(test -d /usr/include/$$(uname -m)-linux-gnu && echo -I/usr/include/$$(uname -m)-linux-gnu) \
	-c $(1).c -o $(2)/$(1).bpf.o && $(BPF_LLVM_STRIP) -g $(2)/$(1).bpf.o)
endef

# Regenerate vsockwatch/ebpf/src/vsock_connect.bpf.o (the detective tracepoint
# probe). Use the pinned clang (BPF_CLANG_VERSION) or vsock-watch-bpf-check will
# flag the result; it has NOT been load-tested against a live kernel as part of
# any regeneration -- see docs/vsock-connect-detection.md §6 before deploying.
vsock-watch-bpf:
	@echo "Regenerating vsockwatch/ebpf/src/vsock_connect.bpf.o..."
	$(call bpf_build,vsock_connect,$(CURDIR)/$(BPF_SRC_DIR))
	@echo "  -> vsockwatch/ebpf/src/vsock_connect.bpf.o (verify with: go test ./vsockwatch/ebpf/...)"

# Regenerate vsockwatch/ebpf/src/vsock_lsm.bpf.o -- the opt-in preventive LSM gate
# (docs/vsock-connect-detection.md §4.6), a SEPARATE object from the above
# (different program type and attach mechanism, independent failure domain). See
# vsock_lsm.c's header comment for what is genuinely unconfirmed against a live
# kernel and MUST be verified on real hardware before enabling
# --lsm-monitor/--lsm-enforce.
vsock-watch-lsm-bpf:
	@echo "Regenerating vsockwatch/ebpf/src/vsock_lsm.bpf.o..."
	$(call bpf_build,vsock_lsm,$(CURDIR)/$(BPF_SRC_DIR))
	@echo "  -> vsockwatch/ebpf/src/vsock_lsm.bpf.o (verify with: go test ./vsockwatch/ebpf/...)"

# Rebuild every eBPF object into a temp dir and require it to be byte-identical
# to the committed one. A byte-for-byte compare is sound because the recipe above
# is reproducible (same clang => same bytes, regardless of directory or distro);
# on a mismatch the disassembly diff is printed to show what actually changed.
# Fails when the clang version differs from BPF_CLANG_VERSION, since then a diff
# may be a compiler difference rather than a stale object.
vsock-watch-bpf-check:
	@have=$$($(BPF_CLANG) --version | sed -n 's/.*clang version \([0-9][0-9.]*\).*/\1/p' | head -n1); \
	if [ "$$have" != "$(BPF_CLANG_VERSION)" ]; then \
		echo "vsock-watch-bpf-check: $(BPF_CLANG) is clang $$have, the committed objects are built with clang $(BPF_CLANG_VERSION)." >&2; \
		echo "  Install clang $(BPF_CLANG_VERSION) (CI: .github/workflows/go.yml, job bpf-objects) or set BPF_CLANG=/path/to/clang-18." >&2; \
		exit 2; \
	fi; \
	tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && rc=0; \
	for o in $(BPF_OBJECTS); do \
		$(call bpf_build,$$o,$$tmp) || exit 1; \
		if cmp -s "$$tmp/$$o.bpf.o" "$(BPF_SRC_DIR)/$$o.bpf.o"; then \
			echo "  ok       $$o.bpf.o"; \
		else \
			echo "  STALE    $$o.bpf.o differs from a fresh build of $$o.c (diff below: committed vs fresh)" >&2; \
			$(BPF_LLVM_OBJDUMP) -d --no-show-raw-insn "$(BPF_SRC_DIR)/$$o.bpf.o" > "$$tmp/committed.dis"; \
			$(BPF_LLVM_OBJDUMP) -d --no-show-raw-insn "$$tmp/$$o.bpf.o" > "$$tmp/fresh.dis"; \
			diff "$$tmp/committed.dis" "$$tmp/fresh.dis" >&2 || true; \
			rc=1; \
		fi; \
	done; \
	[ $$rc -eq 0 ] || { echo "Regenerate with: make vsock-watch-bpf vsock-watch-lsm-bpf" >&2; exit $$rc; }

# Run all tests
test:
	@echo "Running tests for ssh-cert-api..."
	$(MAKE) -C ssh-cert-api test
	@echo "Running tests for ssh-cert-signer..."
	$(MAKE) -C ssh-cert-signer test
	@echo "Running integration tests..."
	go test -v ./...
	$(MAKE) test-cssh

# Shell tests for the cssh client helper (packaging/profile.d/cssh.sh). It is
# shell, not Go, so `go test` never reaches it. Run under both shells cssh
# supports -- an EXIT trap behaves differently in zsh and the suite caught it.
test-cssh:
	bash tests/cssh_extend_test.sh
	@if command -v zsh >/dev/null 2>&1; then zsh tests/cssh_extend_test.sh; fi
	sh tests/cssh_extend_test.sh
	@echo "Running cssh client tests..."
	bash tests/cssh_sidecar_test.sh
	@if command -v zsh >/dev/null 2>&1; then \
		zsh tests/cssh_sidecar_test.sh; \
	else \
		echo "zsh not installed; cssh tested under bash only"; \
	fi
	bash tests/cssh_renewal_bridge_test.sh
	@if command -v zsh >/dev/null 2>&1; then zsh tests/cssh_renewal_bridge_test.sh; fi
	bash tests/cssh_secrets_argv_test.sh
	@if command -v zsh >/dev/null 2>&1; then zsh tests/cssh_secrets_argv_test.sh; fi
	bash tests/cssh_argparse_test.sh
	@if command -v zsh >/dev/null 2>&1; then zsh tests/cssh_argparse_test.sh; fi
	bash tests/cssh_https_terminal_test.sh
	@if command -v zsh >/dev/null 2>&1; then zsh tests/cssh_https_terminal_test.sh; fi
	bash tests/cssh_login_as_test.sh
	@if command -v zsh >/dev/null 2>&1; then zsh tests/cssh_login_as_test.sh; fi
	bash tests/cssh_guards_test.sh
	@if command -v zsh >/dev/null 2>&1; then zsh tests/cssh_guards_test.sh; fi

# Run tests with coverage
test-coverage:
	@echo "Running tests with coverage for ssh-cert-api..."
	$(MAKE) -C ssh-cert-api test-coverage
	@echo "Running tests with coverage for ssh-cert-signer..."
	$(MAKE) -C ssh-cert-signer test-coverage
	@echo "Running integration tests with coverage..."
	go test -v -coverprofile=integration-coverage.out ./...
	go tool cover -html=integration-coverage.out -o integration-coverage.html
	@echo "Integration coverage report generated: integration-coverage.html"

# Upgrade direct Go dependencies in every module to their latest minor/patch
# release, then tidy. Runs per-module because there is no go.work file and
# each go.mod pins its own dependency set. This is a deliberately manual
# operation — Dependabot already handles routine bumps PR-by-PR; use this
# for periodic sweeps or after a security advisory.
#
# After running:
#   1. Review the go.mod/go.sum diff in each module.
#   2. Run `make test` (and ideally `go test -race ./...` per module).
#   3. Commit per-module to keep the bump reviewable.
#
# Use `make upgrade-deps-patch` for patch-only bumps (safer; never crosses
# a minor version boundary).
upgrade-deps:
	@for mod in $(GO_MODULES); do \
		echo "==> Upgrading dependencies in $$mod"; \
		(cd $$mod && go get -u ./... && go mod tidy) || exit 1; \
	done
	@echo
	@echo "Done. Review the diff, run 'make test', then commit per module."

upgrade-deps-patch:
	@for mod in $(GO_MODULES); do \
		echo "==> Upgrading dependencies (patch only) in $$mod"; \
		(cd $$mod && go get -u=patch ./... && go mod tidy) || exit 1; \
	done
	@echo
	@echo "Done. Review the diff, run 'make test', then commit per module."

# Clean all build artifacts
clean:
	@echo "Cleaning ssh-cert-api..."
	$(MAKE) -C ssh-cert-api clean
	@echo "Cleaning ssh-cert-signer..."
	$(MAKE) -C ssh-cert-signer clean
	@echo "Cleaning integration test artifacts..."
	rm -f integration-coverage.out integration-coverage.html

# Build the Enclave Image File for THIS host's architecture. An EIF can only be
# built on hardware of the architecture it targets -- nitro-cli assembles it
# around blobs that exist only for the host arch -- so this no longer attempts
# both and fails on the foreign half.
eif:
	@echo "Building the Enclave Image File for this host's architecture..."
	$(MAKE) -C ssh-cert-signer eif

# Force a specific architecture. Off-native these refuse with an explanation
# rather than failing inside nitro-cli.
eif-amd64:
	@echo "Building AMD64 Enclave Image File..."
	$(MAKE) -C ssh-cert-signer eif-amd64

eif-arm64:
	@echo "Building ARM64 Enclave Image File..."
	$(MAKE) -C ssh-cert-signer eif-arm64

# Run the API service locally
run-api:
	@echo "Running ssh-cert-api locally..."
	$(MAKE) -C ssh-cert-api run

# Run the signer service in a Nitro enclave with debug mode
# Usage: make run-enclave-debug [ARCH=amd64|arm64]
run-enclave-debug:
	@echo "Running ssh-cert-signer in Nitro enclave (debug mode)..."
	@ARCH=$${ARCH:-amd64}; \
	EIF_FILE="ssh-cert-signer/ssh-cert-signer-$$ARCH.eif"; \
	if [ ! -f "$$EIF_FILE" ]; then \
		echo "Enclave Image File ($$EIF_FILE) not found. Building it first..."; \
		$(MAKE) eif-$$ARCH; \
	fi; \
	echo "Using EIF file: $$EIF_FILE"
	@# Check AWS environment variables
	@if [ -z "$(AWS_REGION)" ]; then \
		echo "AWS_REGION not set, will use default: us-east-1"; \
	else \
		echo "Using AWS region: $(AWS_REGION)"; \
	fi
	@echo "Checking AWS credentials..."
	@aws sts get-caller-identity || { \
		echo "ERROR: AWS credentials not configured correctly"; \
		echo "Please run 'aws configure' or set up credentials for the enclave"; \
		exit 1; \
	}
	@# Run the enclave with debug mode enabled
	@ARCH=$${ARCH:-amd64}; \
	EIF_FILE="ssh-cert-signer/ssh-cert-signer-$$ARCH.eif"; \
	nitro-cli run-enclave \
		--cpu-count 1 \
		--memory 1024 \
		--eif-path "$$EIF_FILE" \
		--enclave-cid 16 \
		--debug-mode \
		--attach-console

# --- Multi-distribution package builds -------------------------------------
# Build packages for a distribution you are not running, in a clean container.
# `make package-targets` lists what is available; packaging/targets.tsv is the
# manifest. The container supplies the distribution, this machine supplies the
# architecture -- nothing is cross-compiled or emulated.
#
# Builds COMMITTED state (git archive HEAD), so commit before running.

package-targets:
	@./packaging/targets.sh list

# make package-fedora / package-rhel9 / package-debian-bookworm / ...
package-%:
	./packaging/build-in-container.sh $*

# make lint-package-fedora / ...  builds and lints in one pass
lint-package-%:
	./packaging/build-in-container.sh $* --lint

# Every target in the manifest, sequentially. Stops at the first failure.
packages-all:
	@for t in $$(./packaging/targets.sh list); do \
		echo "==> $$t"; ./packaging/build-in-container.sh $$t --lint || exit 1; \
	done

.PHONY: all build stress vsock-watch vsock-watch-bpf vsock-watch-lsm-bpf vsock-watch-bpf-check test test-cssh test-coverage upgrade-deps upgrade-deps-patch clean eif eif-amd64 eif-arm64 run-api run-enclave-debug package-targets packages-all