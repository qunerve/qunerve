# Third-party notices

Qunerve uses third-party open-source modules. Each component remains governed
by its own license. The inventory below covers the resolved non-standard-library
modules linked into `cmd/qunerve` as of 2026-07-28.

The authoritative versions remain those selected by `go.mod` and `go.sum`.
Release artifacts must include this file, the root `LICENSE`, and all applicable
upstream license and NOTICE texts.

## Apache License 2.0

- `github.com/go-logr/logr` v1.4.3
- `github.com/go-logr/stdr` v1.2.2
- `github.com/minio/highwayhash` v1.0.4
- `github.com/nats-io/jwt/v2` v2.8.2
- `github.com/nats-io/nats-server/v2` v2.14.3
- `github.com/nats-io/nats.go` v1.52.0
- `github.com/nats-io/nkeys` v0.4.16
- `github.com/nats-io/nuid` v1.0.1
- `go.opentelemetry.io/auto/sdk` v1.2.1
- `go.opentelemetry.io/otel` v1.44.0
- `go.opentelemetry.io/otel/exporters/otlp/otlptrace` v1.44.0
- `go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc` v1.44.0
- `go.opentelemetry.io/otel/metric` v1.44.0
- `go.opentelemetry.io/otel/sdk` v1.44.0
- `go.opentelemetry.io/otel/trace` v1.44.0
- `go.opentelemetry.io/proto/otlp` v1.10.0
- `google.golang.org/genproto/googleapis/api`
  v0.0.0-20260526163538-3dc84a4a5aaa
- `google.golang.org/genproto/googleapis/rpc`
  v0.0.0-20260526163538-3dc84a4a5aaa
- `google.golang.org/grpc` v1.82.0

The full Apache License 2.0 text is included in the root `LICENSE`.

## MIT License

- `github.com/antithesishq/antithesis-sdk-go`
  v0.7.0-default-no-op
- `github.com/cenkalti/backoff/v5` v5.0.3
- `github.com/cespare/xxhash/v2` v2.3.0

## BSD 3-Clause License

- `github.com/google/uuid` v1.6.0
- `github.com/grpc-ecosystem/grpc-gateway/v2` v2.29.0
- `github.com/klauspost/compress` v1.18.6
- `golang.org/x/crypto` v0.53.0
- `golang.org/x/net` v0.55.0
- `golang.org/x/sys` v0.46.0
- `golang.org/x/text` v0.38.0
- `golang.org/x/time` v0.15.0
- `google.golang.org/protobuf` v1.36.11

## Dual MIT and Apache License 2.0

- `gopkg.in/yaml.v3` v3.0.1

Parts ported from `libyaml` remain under the MIT License. The remaining files
are under Apache License 2.0.

## Upstream NOTICE attributions

Copyright 2014 gRPC authors.

Copyright 2011-2016 Canonical Ltd.

## Audit result

No GPL, LGPL, AGPL, MPL, EPL, unknown, or unlicensed module was found in the
resolved executable dependency graph. Dependency changes must repeat this
audit and update this inventory before merge.
