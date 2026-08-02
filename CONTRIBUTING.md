# Contributing to Qunerve

Thank you for helping improve Qunerve. The project is pre-1.0 and intentionally
keeps its runtime scope and dependency graph narrow.

## Before you start

Read [ARCHITECTURE.md](ARCHITECTURE.md) first. It describes how `internal/` is
laid out, the role every package has, and the ordered rule that decides where a
new package goes — along with the `make` targets that enforce those boundaries.

Use a GitHub issue to report reproducible defects or documentation gaps.
Discuss substantial API, configuration, architecture, dependency, or feature
changes before investing in an implementation.

Security vulnerabilities do not belong in public issues. Follow
[SECURITY.md](SECURITY.md).

## Development environment

You need:

- Linux or macOS.
- Go 1.26.4.
- Make.

Clone and verify the repository:

```console
git clone https://github.com/qunerve/qunerve.git
cd qunerve
go mod download
make fmt-check
make vet
make engine-import-check auth-import-check sdk-import-check
go test -count=1 ./...
```

Protobuf changes additionally require `protoc`, `protoc-gen-go`, and
`protoc-gen-go-grpc`. Run `make proto` and commit the regenerated bindings.

## Change guidelines

- Keep changes focused on one problem.
- Preserve existing package boundaries, naming, error style, and test style.
- Add no third-party package unless the standard library and current
  dependencies are insufficient. Explain the need and license impact first.
- Keep runtime credentials and trust material in memory after project
  resolution; do not introduce new security-material paths into sidecar
  configuration.
- Never make project-side code import authority-side identity or workspace
  packages.
- Avoid unrelated formatting or mechanical changes.
- Do not commit credentials, generated security domains, runtime state,
  personal paths, or private endpoints.

## Architecture boundaries

Automated import checks protect three dependency rules:

- The runtime core does not depend on gRPC, generated protocols, or IPC.
- The root SDK package remains transport-independent.
- Project-side security consumers cannot reach authority-side signing code.

Run all three checks locally:

```console
make engine-import-check auth-import-check sdk-import-check
```

A change that weakens a check or makes it pass vacuously is not acceptable.

## Tests

Tests should exercise observable behavior and fail for the defect they guard
against. For security, process-lifecycle, persistence, and permission changes,
include a regression test that reaches the relevant boundary rather than only
testing a helper in isolation.

Before opening a pull request:

```console
make fmt-check
make vet
make engine-import-check auth-import-check sdk-import-check
go test -count=1 ./...
git diff --check
```

Use the race detector for concurrency or lifecycle changes:

```console
go test -race -count=2 ./internal/broker/... ./internal/infra/cliprocess/... ./cmd/qunerve/broker/...
```

## Pull requests

Describe:

- The broken behavior or narrowly scoped outcome.
- Why the chosen design fits the current architecture.
- Tests and manual verification performed.
- Dependency, compatibility, security, and migration impact.

Maintainers may request that a broad pull request be split into reviewable
changes.

## Licensing contributions

Qunerve is licensed under Apache-2.0. Unless explicitly stated otherwise,
contributions intentionally submitted for inclusion are provided under the
same license. Only submit work you have the right to contribute.

By participating, you agree to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).
