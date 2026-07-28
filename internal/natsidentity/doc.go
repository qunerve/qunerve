// Package natsidentity encodes the NATS permission templates a Qunerve
// deployment needs. Only the runtime template is implemented — other
// templates (admin, development) are deferred until a concrete workflow
// exists to verify their grants against, the same way this one is
// verified against internal/adapter/natsadapter's real JetStream calls
// (TestRuntimePermissionProfileExercisesEveryCapability).
package natsidentity
