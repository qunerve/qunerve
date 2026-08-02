# Architecture

This document answers one question: **where does new code go?**

It describes the layout of `internal/`, the role every package has, and the
ordered rule that decides which role a new package takes. The dependency
boundaries it describes are checked by `make` targets, not left to convention.

---

## The hexagon and its boundary

Qunerve is a hexagonal (ports-and-adapters) system, but the hexagon covers the
**invocation path**, not the whole module. That distinction explains why there
are six package roles rather than the canonical three.

**Inside the hexagon** — an invocation arrives, is decided on, and is routed:

```
internal/core/*     decides things about an invocation
      ↓ declares what it needs
internal/ports      BrokerConnector, StateStore, ControlStore,
                    PeerRouter, EndpointRegistry, StatusPublisher, ...
      ↑ implemented by
internal/adapter/*  natsadapter, grpcadapter, ipc
```

This is where the pattern earns its keep: the engine is testable with no broker
running, and the transport is substitutable. No package under `internal/core/`
imports a domain package, and `internal/ports` imports only `context` and
`errors`.

**Outside the hexagon** — everything that must exist before an invocation can
happen: reading a project file, issuing credentials, supervising the broker
process, resolving configuration. These are ordinary Go packages that touch the
filesystem, spawn processes, and use driver libraries directly. Making them
hexagonal would mean inventing a `ProjectLoader` port with exactly one
implementation, forever. They are **domain** and **infrastructure** packages.

**Joining the two** — `internal/compose/*`, the composition roots.

---

## The six roles

```mermaid
flowchart TB
    Cmd["cmd/qunerve, pkg/sdk/go/embedded"]

    subgraph Roots["internal/compose/* — assemble concrete implementations"]
        Runtime["runtime"]
        LocalRoot["localroot"]
    end

    subgraph Domain["Domain — named after a Qunerve concept"]
        Project["project"]
        Auth["auth/*"]
        Peering["peering"]
        Broker["broker"]
        Config["config"]
    end

    subgraph Infra["internal/infra/* — mechanisms, no Qunerve concept"]
        Fstx["fstx"]
        CliProcess["cliprocess"]
        Tracing["tracing"]
        CliTest["clitest"]
    end

    subgraph Core["internal/core/* — decision logic, infrastructure-free"]
        Engine["engine"]
        Control["control"]
        InvBlock["invocationblock"]
        Payload["payload"]
        CallerID["callerid"]
    end

    subgraph Ports["internal/ports — outbound contracts, stdlib only"]
        P["BrokerConnector, StateStore,\nControlStore, PeerRouter, ..."]
    end

    subgraph Adapters["internal/adapter/* — the runtime's own traffic, on a wire"]
        Grpc["grpcadapter"]
        Nats["natsadapter"]
        Ipc["ipc"]
    end

    Cmd --> Roots
    Roots --> Domain
    Roots --> Core
    Roots --> Adapters
    Domain --> Core
    Domain --> Infra
    Core --> Ports
    Adapters -.implements.-> Ports
```

**Composition roots** (`internal/compose/*`) choose concrete implementations and
wire them together. They may import every other role; in exchange **nothing
inside `internal/` may import them** — only entry points may. One subpackage per
thing composed: `compose/runtime` assembles the runtime object graph,
`compose/localroot` assembles the on-disk root. They are peers, not parent and
child.

**Core** (`internal/core/*`) holds decision logic that must be testable without
infrastructure. It may import ports and other core packages. Never an adapter, a
composition root, or a driver library.

**Ports** (`internal/ports`) holds the outbound contracts core declares and
infrastructure satisfies. Standard library only, ever.

**Adapters** (`internal/adapter/*`) carry *the runtime's own traffic* over a
concrete external protocol or client library.

**Domain packages** (top level) own a Qunerve concept end to end.

**Infrastructure packages** (`internal/infra/*`) are a general mechanism —
filesystem, process, telemetry, test scaffolding — owning no Qunerve concept and
carrying none of the runtime's traffic.

> `infra/` and `adapter/` are both infrastructure in the hexagonal sense; the
> split is what they carry. An adapter puts the runtime's own traffic on a wire
> and is substitutable for another implementation of the same port. An `infra/`
> package is a local mechanism the runtime uses — it satisfies no port and has
> no alternative implementation waiting behind it.

---

## Where does a new package go?

The rule governs **depth-1** placement. A subpackage takes its parent's role and
stays with its parent — `broker/lifecycle` is a pure state machine, but it
belongs to the broker concept, and pulling it into `core/` because it happens to
satisfy the decision test would scatter a cohesive package. Same for
`auth/layout`.

Apply in order. The first match decides.

1. **Contract.** Only interfaces and the types crossing them, no dependency
   beyond stdlib, implemented by infrastructure and consumed by core?
   → `internal/ports/`

2. **Wire.** Primary job is carrying *the runtime's own traffic* over a concrete
   external protocol or client library — connection, encoding, error
   translation? → `internal/adapter/<name>/`

   *"The runtime's own traffic" means invocations and the control plane routing
   them. It is what separates `grpcadapter`, `natsadapter`, and `ipc` from
   `tracing`, which also dials a remote service over gRPC but carries
   out-of-band telemetry.*

3. **Decision.** Primary job is deciding something about an invocation,
   exercisable with no socket, process, or filesystem?
   → `internal/core/<name>/`

4. **Assembly.** Exists to select concrete implementations and connect them,
   with no behavior of its own worth testing in isolation?
   → `internal/compose/<what-it-composes>/`

5. **Concept.** Owns a Qunerve concept — something a maintainer would name when
   describing what the product does? → **domain package**, top level, named for
   that concept.

6. Otherwise → `internal/infra/<mechanism>/`, named for the mechanism.

A top-level *domain* name states a concept, not a technology. Packages named for
a vendor or protocol are either adapters (rule 2) or a family of
technology-specific packages grouping under one directory. This constrains
domain names, not `infra/` names — an infrastructure package is named for its
mechanism, so `tracing` and `fstx` are correct as they stand.

---

## Every package and its role

| Package | Role |
|---|---|
| `compose/runtime` | Composition root — assembles the runtime object graph |
| `compose/localroot` | Composition root — assembles the on-disk root |
| `core/engine` | Core — the invocation engine |
| `core/control` | Core — distributed control-plane decision logic |
| `core/invocationblock` | Core — fleet-wide and per-service invocation denial |
| `core/payload` | Core — payload and metadata size policy |
| `core/callerid` | Core — decides whether a caller assertion is authentic |
| `ports` | Ports — outbound contracts, stdlib only |
| `adapter/grpcadapter` | Adapter — gRPC over the core engine |
| `adapter/natsadapter` | Adapter — NATS connector, state store, control KV, registry |
| `adapter/ipc` | Adapter — Unix socket lifecycle for the local gRPC server |
| `project` | Domain — deployment project: schema, loading, verification |
| `auth/workspace` | Domain — the local authority; holds signing keys |
| `auth/badge` | Domain — signed identity badges |
| `auth/identity` | Domain — issued identity material |
| `auth/layout` | Domain — path resolution for auth material |
| `broker` | Domain — supervises the managed NATS server process |
| `broker/lifecycle` | Domain — pure lifecycle state machine for the broker |
| `peering` | Domain — direct sidecar-to-sidecar data plane |
| `config` | Domain — loads and validates the sidecar's YAML configuration |
| `infra/fstx` | Infrastructure — staged, atomically published filesystem changes |
| `infra/cliprocess` | Infrastructure — local per-host process bookkeeping |
| `infra/tracing` | Infrastructure — OpenTelemetry wiring |
| `infra/clitest` | Infrastructure — on-disk fixtures, reachable only from tests |
| `natsidentity` | Pending — NATS permission templates |
| `natsnames` | Pending — wire-visible NATS subject/stream/bucket names |
| `natspki` | Pending — X.509 issuance *and* the NATS JWT trust chain |

The three `nats`-prefixed packages sit at depth 1 awaiting a separate
consolidation that will group them and separate the generic X.509 certificate
authority from the NATS signing trust chain. `natsnames` would be `infra/` under
rule 6; moving it twice would be waste.

`config` matches rule 5 today, but its consumers are almost entirely the public
SDK, which makes its placement a question about the SDK's dependency boundary
rather than about this taxonomy. It is owned by that work.

---

## Decided cases

These are settled so they are not re-litigated:

- **`peering` is a domain package, not an adapter.** It uses gRPC and implements
  `PeerRouter`, but its job is the peering *feature* — session policy, route
  selection, the decision to use a direct path at all. A package is not an
  adapter merely because it satisfies a port. If peering's transport is later
  extracted as a standalone client, that extracted piece is an adapter.
- **`broker` is a domain package, not an adapter.** It owns a managed
  dependency's lifecycle. The NATS *client* is `adapter/natsadapter`; the NATS
  *server process* is `broker`.
- **`tracing` is infrastructure, not an adapter.** It dials an OTLP collector
  over gRPC, but telemetry is not the runtime's own traffic, and observability
  is not a Qunerve concept.
- **`clitest` is infrastructure.** Test scaffolding is a mechanism. It is
  reachable only from tests, which is worth knowing but not worth a seventh
  role.

---

## Enforcement

Boundaries here are machine-checked. Each target resolves a dependency closure
with `go list -deps` and fails the build if a forbidden edge appears.

| Target | Asserts |
|---|---|
| `make engine-import-check` | `internal/core/...` reaches no gRPC, no generated `api/`, no `adapter/ipc` |
| `make lifecycle-import-check` | `broker/lifecycle` reaches no process control, NATS, YAML, or sibling domains |
| `make auth-import-check` | project-side code never reaches `auth/workspace` or `auth/identity` |
| `make setup-import-check` | `compose/localroot` reaches both sides it coordinates, and project-side code does not reach it |
| `make sdk-import-check` | `pkg/sdk/go` is contract-only — no gRPC, no `api/`, no `internal/` |

Two targets prove the checks themselves still work by making a forbidden import
and requiring a non-zero exit: `make test-lifecycle-import-check-fails` and
`make test-setup-import-check-fails`.

These targets name package paths as **literal strings**. Moving a package
without updating them leaves a target passing while guarding nothing — silent,
and worse than a compile error. Grep the whole repository, not just Go files,
before moving a package: the `Makefile`, `.github/workflows/`, and Markdown all
carry package paths.

**Planned:** a `make layout-check` target asserting the structural rule — that
depth-1 under `internal/` matches a declared allow-list, that `ports` reaches
nothing outside stdlib, that `core/` never reaches `adapter/`, and that nothing
under `internal/` reaches `internal/compose/`. The last three are true today;
the allow-list is the new information. It lands once the pending NATS
consolidation and the `config` question stop changing the permitted set.

---

For the reasoning behind this layout, see spec `001h` in the `specs/`
repository. For how to work in this repository, see
[CONTRIBUTING.md](CONTRIBUTING.md).
