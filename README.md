# Qunerve

[![CI](https://github.com/qunerve/qunerve/actions/workflows/ci.yml/badge.svg)](https://github.com/qunerve/qunerve/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/qunerve/qunerve.svg)](https://pkg.go.dev/github.com/qunerve/qunerve)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Qunerve is a lightweight runtime that serves as the shared nervous system for
distributed applications: a backbone for connectivity, coordination, and
governance across services. It provides one consistent contract for
communication, durable messaging, discovery, shared state, secure identity,
policy enforcement, routing, and tracing.

Our mission is to make distributed systems, including AI-powered services and
agents, simpler to build, connect, govern, and operate.

## Why Qunerve

Distributed applications repeatedly assemble the same infrastructure:
service calls, messaging, discovery, shared state, identity, authorization,
routing, lifecycle handling, and telemetry. When each service integrates
these concerns independently, application code accumulates infrastructure
plumbing and failure behavior becomes inconsistent across the system.

Qunerve moves those shared concerns into a runtime boundary. Applications use
explicit operations to invoke services, publish and consume events, and work
with coordination state. The runtime handles registration, discovery,
delivery, routing, identity, policy enforcement, trace propagation, and
recovery behavior consistently across services.

Qunerve supports two runtime shapes:

- **Sidecar:** applications in any language with gRPC and Protobuf support
  connect to a local runtime over a Unix socket.
- **Embedded:** Go applications link the same runtime engine directly into
  their process and remove the local IPC hop.

> [!WARNING]
> Qunerve is pre-1.0. APIs, configuration, and operational behavior may change
> before a stable release. It has not yet established production-scale or
> independent security-audit evidence.

## What makes Qunerve different

| Value | What it means |
|---|---|
| **One application contract** | Service invocation, durable events, coordination state, discovery, identity, policy, and tracing follow one runtime model instead of separate service-level integrations. |
| **One engine, two runtime shapes** | Sidecar and embedded deployments share the same core behavior. Teams can cross language and process boundaries through the sidecar or run in process with Go. |
| **Coordinated routing with a direct path** | Unary service calls normally use coordinated routing and can use authenticated direct peer sessions when available, with safe fallback before delivery is attempted. |
| **Durability and concurrency built in** | Events use durable, at-least-once delivery. Shared coordination state supports compare-and-swap updates for race-safe distributed decisions. |
| **Identity and governance at the runtime boundary** | Scoped identities, encrypted transport, permission boundaries, distributed desired state, and local admission checks apply consistently before application delivery. |
| **A complete local operational flow** | The CLI creates security domains and deployment projects, supervises brokers and sidecars, validates configuration, reports status, and supports deliberate identity and certificate reissuance. |

## What works today

- **Service invocation:** register named services, distribute calls across
  replicas, and serve requests without applications hosting network servers.
- **Durable messaging:** publish events and consume them through
  load-balanced consumer groups with at-least-once delivery.
- **Coordination state:** store small shared values with versioned,
  compare-and-swap updates.
- **Discovery and routing:** discover registered services, route calls through
  the shared backbone, and optionally establish reusable direct peer sessions.
- **Runtime governance:** reconcile durable desired state locally, enforce
  global or service-scoped invocation blocks, and retain the last valid policy
  through temporary disconnection.
- **Security:** create certificate authorities, issue signed identity badges,
  use scoped credentials, enforce TLS or broker mTLS, and authenticate direct
  peers with dedicated identities.
- **Observability:** propagate W3C trace context across invocation and event
  boundaries and export traces through OpenTelemetry.
- **Local operations:** run a lifecycle-supervised embedded broker, manage
  detached sidecars, inspect status and logs, and detect configuration drift.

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
qunerve --help
```

Or build from a checkout:

```console
git clone https://github.com/qunerve/qunerve.git
cd qunerve
make build
./bin/qunerve version
./bin/qunerve --help
```

`qunerve version` (or `qunerve --version`) reports the resolved build
identity: a tagged release, a Make-built repository revision, an
installed module version, or `dev` plus the available VCS revision for a
plain `go build`. Include its output when filing an issue.

`qunerve --help`, `qunerve -h`, and bare `qunerve` all print the command
inventory; `qunerve help <command>` (or `qunerve <command> --help`)
prints detailed help for one command.

## Secure quickstart

One Qunerve directory holds both halves of a local setup. `project/` is the
portable application configuration and its binding to delivered auth; `auth/`
is the local authority, which owns private signing keys and issues everything
the project consumes.

```console
mkdir amazon
cd amazon

qunerve new
qunerve auth new

cd qunerve/auth
qunerve auth badge new sidecar api
qunerve auth status

cd ../project
qunerve sidecar new api

qunerve status
qunerve broker config validate
qunerve broker start
qunerve broker status
qunerve sidecar validate api

qunerve broker stop
```

This creates real certificate authorities, broker TLS material, NATS operator
and account trust, a scoped sidecar badge, a bound project, and a managed
broker. No credentials or certificates are hand-written.

`qunerve new` and `qunerve auth new` compose in either order, and each accepts
an optional directory name in place of the default `qunerve`. Run them from an
application root; `qunerve init` and `qunerve auth init` are their
current-directory counterparts. To consume auth issued elsewhere instead of
creating a local authority, run `qunerve auth config <path>` from the project.

The resulting layout is:

```text
amazon/
  qunerve/
    .qunerve/              local setup and broker runtime state, ignored by Git
    project/               portable configuration
      qunerve.yaml
      auth.yaml            binding to delivered auth, ignored by Git
      broker/broker.conf
      sidecars/
    auth/                  local authority, ignored by Git
      authority.yaml       issuance policy
      authority/           private signing material
      bundle/              issued material a runtime consumes
```

Never mount `auth/authority/` or the aggregate `qunerve/` directory into a
container. A runtime needs only `project/`, its own `.qunerve/` state subtree,
and `auth/bundle/` read-only.

For complete application flows, including direct peering and broker-outage
behavior, see [examples](https://github.com/qunerve/examples).

## Runtime contract

The sidecar exposes a language-neutral gRPC and Protobuf contract over a local
Unix socket. Applications can generate clients for any language supported by
gRPC without importing Qunerve's runtime internals.

Go applications can use the official SDK. Its root contract is independent of
the chosen runtime shape:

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

Sidecar applications use a local gRPC client. Embedded Go applications link
the runtime engine directly. Both shapes expose the same application
operations and share the same core behavior.

## Architecture

Qunerve follows a hexagonal dependency direction:

```text
Any-language application             Go application
          |                                |
          v                                v
 gRPC and Protobuf                    Go SDK contract
          |                                |
          v                                v
  sidecar runtime --------------> shared runtime core
                                         |
                                         v
                                  ports and adapters
                                         |
                        +----------------+----------------+
                        |                |                |
                  managed broker    direct peers    state, control,
                                                    and tracing
```

Core packages do not import gRPC, generated protocol packages, or process
supervision. Import-graph checks enforce the engine, SDK, and security-domain
boundaries in CI.

## Develop

```console
make fmt-check
make vet
make engine-import-check auth-import-check sdk-import-check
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

The runtime is implemented in Go and currently uses NATS and JetStream as its
supported operational foundation. The official application SDK is currently
Go, while sidecar clients can be generated from the language-neutral Protobuf
contract.

Qunerve does not yet claim:

- Windows support or native SDKs beyond Go.
- A high-availability managed broker topology.
- Kubernetes operators, a web console, or multi-cluster management.
- Configurable retries, circuit breakers, rate limits, or durable workflows.
- NAT traversal, disconnected local spooling, or production-scale evidence.

See the [public documentation](https://qunerve.io/docs/) for concepts,
operational guidance, and the current limitation set.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing a change, and
[ARCHITECTURE.md](ARCHITECTURE.md) for how the module is laid out and where new
code goes. Community participation is governed by
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

Do not report vulnerabilities through public issues. Follow
[SECURITY.md](SECURITY.md) for private reporting.

## License

Qunerve is licensed under the [Apache License 2.0](LICENSE). Third-party
components retain their own licenses; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
