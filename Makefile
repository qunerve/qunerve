GOPATH_BIN := $(shell go env GOPATH)/bin
export PATH := $(GOPATH_BIN):$(PATH)

.PHONY: all generate check test build e2e engine-import-check lifecycle-import-check test-lifecycle-import-check-fails auth-import-check setup-import-check test-setup-import-check-fails sdk-import-check coverage coverage-check clean

all: proto build test lifecycle-import-check test-lifecycle-import-check-fails setup-import-check test-setup-import-check-fails

VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT)

build:
	go build -ldflags "$(LDFLAGS)" -o bin/qunerve ./cmd/qunerve

proto:
	protoc \
		--go_out=. --go_opt=module=github.com/qunerve/qunerve \
		--go-grpc_out=. --go-grpc_opt=module=github.com/qunerve/qunerve \
		api/runtime/v1/qunerve.proto api/peering/v1/peering.proto api/broker/v1/broker.proto

test:
	go test ./...

vet:
	go vet ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo 'gofmt: files above are not formatted' && exit 1)

# Runtime-independence constraint: no core package may import gRPC,
# generated protocol packages, or Unix-socket/listener concerns. The whole
# of internal/core is checked, not one package inside it, so a core package
# added later inherits the constraint instead of escaping it.
#
# `go list` errors are fatal rather than suppressed: a check whose target
# cannot be resolved reports an empty dependency set and passes vacuously,
# which is worse than no check at all.
engine-import-check:
	@pkgs=$$(go list ./internal/core/...) || { echo 'engine-import-check FAILED — cannot resolve ./internal/core/...'; exit 1; }; \
	for pkg in $$pkgs; do \
		deps=$$(go list -deps $$pkg) || { echo "engine-import-check FAILED — cannot resolve $$pkg"; exit 1; }; \
		bad=$$(echo "$$deps" | grep -E 'google.golang.org/grpc|github.com/qunerve/qunerve/api/|github.com/qunerve/qunerve/internal/adapter/ipc' || true); \
		if [ -n "$$bad" ]; then \
			echo "engine-import-check FAILED — $$pkg depends on:"; echo "$$bad"; exit 1; \
		fi; \
	done; \
	echo "engine-import-check OK"

lifecycle-import-check:
	@deps=$$(go list -deps ./internal/broker/lifecycle) || { echo 'lifecycle-import-check FAILED — cannot resolve ./internal/broker/lifecycle'; exit 1; }; \
	pkgdeps=$$(echo "$$deps" | grep -v 'github.com/qunerve/qunerve/internal/broker/lifecycle$$'); \
	bad=$$(echo "$$pkgdeps" | grep -E 'github.com/qunerve/qunerve/internal/infra/cliprocess|github.com/qunerve/qunerve/internal/broker|github.com/qunerve/qunerve/internal/project|github.com/qunerve/qunerve/internal/adapter|github.com/qunerve/qunerve/api|google.golang.org/grpc|github.com/nats-io/nats-server|github.com/nats-io/nats\.go|github.com/golang-jwt/jwt|github.com/nats-io/jwt/v2|github.com/nats-io/nkeys|gopkg\.in/yaml|^os/exec$$|^os/signal$$|^golang.org/x/sys/unix$$|github.com/qunerve/qunerve/cmd/qunerve' || true); \
	direct_sys=$$(go list -f '{{join .Imports "\n"}}' ./internal/broker/lifecycle | grep -E '^syscall$$' || true); \
	bad="$$bad$$direct_sys"; \
	if [ -n "$$bad" ] && [ "$$bad" != "" ]; then \
		echo "lifecycle-import-check FAILED — internal/broker/lifecycle depends on:"; echo "$$bad"; exit 1; \
	fi; \
	echo "lifecycle-import-check OK"

test-lifecycle-import-check-fails:
	@trap 'rm -f internal/broker/lifecycle/forbidden_import_test_dummy.go' EXIT; \
	echo "package lifecycle\nimport _ \"os/exec\"" > internal/broker/lifecycle/forbidden_import_test_dummy.go; \
	if make lifecycle-import-check >/dev/null 2>&1; then \
		echo "test-lifecycle-import-check-fails FAILED: check passed despite forbidden import"; exit 1; \
	else \
		echo "test-lifecycle-import-check-fails OK (correctly caught forbidden import)"; \
	fi

# Security directionality: the security domain produces security material and
# the deployment project consumes it. Project-side code may import layout and
# badge — resolving a path or verifying a signature grants nothing — but never
# workspace or identity, which hold signing keys.
#
# This is the machine-checked form of that rule. Without it the package table
# between producers and consumers would be documentation only, and the rule
# that project-side commands never read authority material would rest on
# reviewers noticing an import line.
# Authority-side packages legitimately reach signing material: auth issues it,
# and setup composes project creation with local authority creation. Every
# other cmd/qunerve package, plus internal/project, is project-side and is
# derived rather than listed, so a command package added later is covered the
# moment it exists and exempting one is a visible edit here.
AUTHORITY_SIDE_CMD := auth setup
PROJECT_SIDE = $(addsuffix ...,$(filter-out $(addprefix ./cmd/qunerve/,$(addsuffix /,$(AUTHORITY_SIDE_CMD))),$(sort $(dir $(wildcard ./cmd/qunerve/*/*.go))))) ./internal/project/...
DOMAIN_ONLY := github.com/qunerve/qunerve/internal/auth/workspace|github.com/qunerve/qunerve/internal/auth/identity

auth-import-check:
	@checked=0; \
	for pkg in $(PROJECT_SIDE); do \
		go list $$pkg >/dev/null 2>&1 || continue; \
		checked=$$((checked+1)); \
		deps=$$(go list -deps $$pkg) || { echo "auth-import-check FAILED — cannot resolve $$pkg"; exit 1; }; \
		bad=$$(echo "$$deps" | grep -E '$(DOMAIN_ONLY)' || true); \
		if [ -n "$$bad" ]; then \
			echo "auth-import-check FAILED — project-side package $$pkg reaches authority material:"; \
			echo "$$bad"; exit 1; \
		fi; \
	done; \
	if [ $$checked -eq 0 ]; then \
		echo "auth-import-check INACTIVE — no project-side packages exist yet (stages 4-5)."; \
		echo "  This check guards nothing until they do; it is not a passing result."; \
	else \
		echo "auth-import-check OK — $$checked project-side package tree(s) verified"; \
	fi

# Local-root coordination: internal/compose/localroot stages a common local
# Qunerve root containing both project/ and, when local auth is used, auth/.
# That is exactly the reach auth-import-check exists to keep out of
# PROJECT_SIDE, so internal/compose/localroot is the one explicit, privileged
# exception for that boundary — it must actually reach both
# internal/project and authority material (internal/auth/workspace),
# and PROJECT_SIDE must not reach it, which would reopen the same hole
# through a side door.
#
# This only re-asserts the exception against PROJECT_SIDE, the boundary
# auth-import-check already names. It does not audit every production
# package in the module, so it does not by itself prove
# internal/compose/localroot is the only package anywhere that reaches both
# dependencies — a new package elsewhere importing both directly would not
# be caught here.
SETUP_COORDINATOR := github.com/qunerve/qunerve/internal/compose/localroot

setup-import-check:
	@deps=$$(go list -deps ./internal/compose/localroot) || { echo 'setup-import-check FAILED — cannot resolve ./internal/compose/localroot'; exit 1; }; \
	missing=""; \
	echo "$$deps" | grep -q 'github.com/qunerve/qunerve/internal/project' || missing="$$missing internal/project"; \
	echo "$$deps" | grep -q 'github.com/qunerve/qunerve/internal/auth/workspace' || missing="$$missing internal/auth/workspace"; \
	if [ -n "$$missing" ]; then \
		echo "setup-import-check FAILED — internal/compose/localroot does not reach:$$missing"; exit 1; \
	fi; \
	for pkg in $(PROJECT_SIDE); do \
		go list $$pkg >/dev/null 2>&1 || continue; \
		deps=$$(go list -deps $$pkg) || { echo "setup-import-check FAILED — cannot resolve $$pkg"; exit 1; }; \
		bad=$$(echo "$$deps" | grep -F '$(SETUP_COORDINATOR)' || true); \
		if [ -n "$$bad" ]; then \
			echo "setup-import-check FAILED — project-side package $$pkg imports the setup coordinator:"; \
			echo "$$bad"; exit 1; \
		fi; \
	done; \
	echo "setup-import-check OK — internal/compose/localroot coordinates, project-side code does not import it"

# setup-import-check names SETUP_COORDINATOR as a literal path, so a move
# that forgets it leaves the target passing while guarding nothing — silent,
# and worse than a compile error. This proves the literal still matches by
# making a project-side package import the coordinator and requiring the
# check to reject it. cmd/qunerve/ctl is used rather than internal/project
# because the coordinator imports internal/project, and the resulting cycle
# would fail the check for the wrong reason.
test-setup-import-check-fails:
	@trap 'rm -f cmd/qunerve/ctl/forbidden_import_test_dummy.go' EXIT; \
	printf 'package ctl\n\nimport _ "%s"\n' '$(SETUP_COORDINATOR)' > cmd/qunerve/ctl/forbidden_import_test_dummy.go; \
	if make setup-import-check >/dev/null 2>&1; then \
		echo "test-setup-import-check-fails FAILED: check passed despite a project-side import of the setup coordinator"; exit 1; \
	else \
		echo "test-setup-import-check-fails OK (correctly caught forbidden import)"; \
	fi

# SDK dependency split: the SDK root package is contract-only — no gRPC,
# generated protocol packages, or runtime internals. Sidecar applications
# link the transport through pkg/sdk/go/sidecar; embedded applications link
# the runtime through pkg/sdk/go/embedded.
sdk-import-check:
	@deps=$$(go list -deps ./pkg/sdk/go 2>/dev/null); \
	bad=$$(echo "$$deps" | grep -E 'google.golang.org/grpc|github.com/qunerve/qunerve/api/|github.com/qunerve/qunerve/internal/' || true); \
	if [ -n "$$bad" ]; then \
		echo "sdk-import-check FAILED — pkg/sdk/go depends on:"; echo "$$bad"; exit 1; \
	fi; \
	echo "sdk-import-check OK"

# Coverage over hand-written code only; generated protobuf bindings beneath
# api/ are not meaningful coverage targets.
COVERPKG := ./cmd/...,./internal/...,./pkg/...
COVER_THRESHOLD := 70

coverage:
	go test ./... -coverprofile=coverage.out -coverpkg=$(COVERPKG) -count=1
	go tool cover -func=coverage.out | tail -1
	@echo "HTML report: go tool cover -html=coverage.out"

coverage-check: coverage
	@pct=$$(go tool cover -func=coverage.out | tail -1 | grep -oE '[0-9]+\.[0-9]+'); \
	awk -v p="$$pct" -v t="$(COVER_THRESHOLD)" 'BEGIN { if (p+0 < t+0) { printf "coverage %.1f%% is below threshold %s%%\n", p, t; exit 1 } else { printf "coverage %.1f%% meets threshold %s%%\n", p, t } }'

clean:
	rm -rf bin
