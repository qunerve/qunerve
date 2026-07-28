# Qunerve

[![CI](https://github.com/qunerve/qunerve/actions/workflows/ci.yml/badge.svg)](https://github.com/qunerve/qunerve/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/qunerve/qunerve.svg)](https://pkg.go.dev/github.com/qunerve/qunerve)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Qunerve is a lightweight, NATS-native distributed application runtime for Go.
Applications use one contract for synchronous invocation, durable events,
coordination state, identity, and trace propagation.

Qunerve supports two runtime shapes:

- **Sidecar:** applications use gRPC over a local Unix socket.
- **Embedded:** Go applications link the same runtime engine in process.

> [!WARNING]
> Qunerve is pre-1.0. APIs, configuration, and operational behavior may change
> before a stable release. It has not yet established production-scale or
> independent security-audit evidence.

## What works today

- Synchronous service invocation over NATS request/reply.
- Durable publish/subscribe and key-value state through JetStream.
- Sidecar and embedded Go clients with the same application-facing contract.
- OTLP trace export and propagation across runtime boundaries.
- A Qunerve-managed, embedded NATS server with lifecycle supervision.
- Security-domain creation, scoped NATS credentials, TLS, and broker mTLS.
- Identity-bound, mutually authenticated direct peering with broker fallback.

## Requirements

- Linux or macOS. Windows is not currently supported.
- Go 1.26.4.
- Make for the repository development commands.
- Docker with Compose support only when running containerized examples.

The managed broker is embedded in the `qunerve` binary; a separate
`nats-server` installation is not required.

## Install

Install the latest source version:

```console
go install github.com/qunerve/qunerve/cmd/qunerve@latest
qunerve version
```

Or build from a checkout:

```console
git clone https://github.com/qunerve/qunerve.git
cd qunerve
make build
./bin/qunerve version
```

## Secure quickstart

The security domain is the authority workspace. The deployment project
contains application configuration and a local binding to the delivered
security artifacts.

```console
mkdir qunerve-demo
cd qunerve-demo

qunerve security new security --client-auth-required
cd security
qunerve security badge new sidecar api
qunerve security status
cd ..

qunerve deployment new deployment --security ./security
cd deployment
qunerve sidecar new api

qunerve status
qunerve broker config validate
qunerve broker start
qunerve broker status
qunerve sidecar validate api

qunerve broker stop
```

This creates real certificate authorities, broker TLS material, NATS operator
and account trust, a scoped sidecar badge, a bound deployment, and a managed
broker. No credentials or certificates are hand-written.

For complete application flows, including direct peering and broker-outage
behavior, see [qunerve-examples](https://github.com/qunerve/qunerve-examples).

## Runtime contract

Application code depends on the root Go SDK contract:

```go
import qunerve "github.com/qunerve/qunerve/pkg/sdk/go"
```

Choose a runtime adapter at construction:

```go
import (
    "github.com/qunerve/qunerve/pkg/sdk/go/embedded"
    "github.com/qunerve/qunerve/pkg/sdk/go/sidecar"
)
```

The root SDK stays transport-independent. Sidecar applications link the gRPC
client; embedded applications link the runtime engine and broker adapters.

## Architecture

Qunerve follows a hexagonal dependency direction:

```text
application
    |
    v
Go SDK contract
    |
    v
runtime core <--- ports <--- adapters
    |                         |
    +--- sidecar transport    +--- NATS, peering, tracing
    +--- embedded runtime
```

Core packages do not import gRPC, generated protocol packages, or process
supervision. Import-graph checks enforce the engine, SDK, and security-domain
boundaries in CI.

## Develop

```console
make fmt-check
make vet
make engine-import-check security-import-check sdk-import-check
make test
```

Run the uncached suite before submitting a change:

```console
go test -count=1 ./...
```

Regenerating protobuf bindings additionally requires `protoc`,
`protoc-gen-go`, and `protoc-gen-go-grpc`:

```console
make proto
```

## Project status and limitations

Qunerve currently focuses on one Go/NATS runtime foundation. It does not yet
claim:

- Windows support or native SDKs beyond Go.
- A high-availability managed broker topology.
- Kubernetes operators, a web console, or multi-cluster management.
- Configurable retries, circuit breakers, rate limits, or durable workflows.
- NAT traversal, disconnected local spooling, or production-scale evidence.

See the [public documentation](https://qunerve.io/docs/) for concepts,
operational guidance, and the current limitation set.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing a change. Community
participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

Do not report vulnerabilities through public issues. Follow
[SECURITY.md](SECURITY.md) for private reporting.

## License

Qunerve is licensed under the [Apache License 2.0](LICENSE). Third-party
components retain their own licenses; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
