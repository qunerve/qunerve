GOPATH_BIN := $(shell go env GOPATH)/bin
export PATH := $(GOPATH_BIN):$(PATH)

.PHONY: all build proto test vet fmt-check engine-import-check sdk-import-check security-import-check coverage coverage-check clean

all: proto build test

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

# Runtime-independence constraint: the core engine must not import gRPC,
# generated protocol packages, or Unix-socket/listener concerns.
#
# `go list` errors are fatal rather than suppressed: a check whose target
# cannot be resolved reports an empty dependency set and passes vacuously,
# which is worse than no check at all.
engine-import-check:
	@deps=$$(go list -deps ./internal/core/engine) || { echo 'engine-import-check FAILED — cannot resolve ./internal/core/engine'; exit 1; }; \
	bad=$$(echo "$$deps" | grep -E 'google.golang.org/grpc|github.com/qunerve/qunerve/api/|github.com/qunerve/qunerve/internal/ipc' || true); \
	if [ -n "$$bad" ]; then \
		echo "engine-import-check FAILED — internal/core/engine depends on:"; echo "$$bad"; exit 1; \
	fi; \
	echo "engine-import-check OK"

# Security directionality: the security domain produces security material and
# the deployment project consumes it. Project-side code may import layout and
# badge — resolving a path or verifying a signature grants nothing — but never
# workspace or identity, which hold signing keys.
#
# This is the machine-checked form of that rule. Without it the package table
# between producers and consumers would be documentation only, and the rule
# that project-side commands never read authority material would rest on
# reviewers noticing an import line.
PROJECT_SIDE := ./cmd/qunerve/project/... ./internal/project/...
DOMAIN_ONLY := github.com/qunerve/qunerve/internal/security/workspace|github.com/qunerve/qunerve/internal/security/identity

security-import-check:
	@checked=0; \
	for pkg in $(PROJECT_SIDE); do \
		go list $$pkg >/dev/null 2>&1 || continue; \
		checked=$$((checked+1)); \
		deps=$$(go list -deps $$pkg) || { echo "security-import-check FAILED — cannot resolve $$pkg"; exit 1; }; \
		bad=$$(echo "$$deps" | grep -E '$(DOMAIN_ONLY)' || true); \
		if [ -n "$$bad" ]; then \
			echo "security-import-check FAILED — project-side package $$pkg reaches authority material:"; \
			echo "$$bad"; exit 1; \
		fi; \
	done; \
	if [ $$checked -eq 0 ]; then \
		echo "security-import-check INACTIVE — no project-side packages exist yet (stages 4-5)."; \
		echo "  This check guards nothing until they do; it is not a passing result."; \
	else \
		echo "security-import-check OK — $$checked project-side package tree(s) verified"; \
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
