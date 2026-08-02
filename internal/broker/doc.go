// Package broker manages the embedded NATS broker: detecting forbidden
// security-mode-owned keys in the project's own broker/broker.conf,
// rendering the effective configuration that combines it with the
// project's resolved security material, and parsing both with the real
// NATS server configuration parser rather than a private approximation of
// its grammar. It also owns the broker child's process lifecycle
// (starting, readiness, control socket, shutdown), the JetStream resource
// bootstrap the parent CLI runs against a freshly started broker, and the
// two guarantees a launch's registration carries end to end: a
// configuration digest (ConfigDigest/ComputeCurrentConfigDigest) proving
// the effective config a launch is verified against is the one it
// actually parsed, and a deployment security identity
// (DeploymentSecurityIdentity/CheckDeploymentSecurityIdentity) tying
// JetStream's on-disk data to the trust material — CA, operator, system
// account, and deployment account — it was created under, so a later
// launch under different, incompatible trust material is refused rather
// than silently reinterpreting existing data.
//
// It consumes internal/project's Resolved — the output of that package's
// own project loader — and never resolves security material on its own
// or reaches into a security domain's authority/ subtree.
//
// The parent CLI (cmd/qunerve/broker) claims and finalizes every launch
// as a typed KindBroker registration through internal/infra/cliprocess
// (ClaimBroker/FinalizeBroker), carrying this package's Workspace paths,
// ConfigDigest, and DeploymentSecurityIdentity alongside the launch
// identifier that registration mints. RunChild (child.go), the hidden
// broker-child entry point, independently re-verifies every one of those
// fields against what it can itself observe — the registration it was
// actually given, and the effective config it actually parses — before
// ever starting the embedded server, rather than trusting the arguments
// it was launched with at face value.
package broker
