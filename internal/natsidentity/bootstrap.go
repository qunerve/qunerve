package natsidentity

import (
	"github.com/nats-io/jwt/v2"

	"github.com/qunerve/qunerve/internal/natsnames"
)

// BootstrapPermissions returns the provisioning credential's NATS permission
// grant. It is the widest profile in a domain — it may create and update the
// streams and key-value buckets a deployment needs — and it is deliberately
// not a badge: nothing hands it to an actor, and only broker start reads it.
//
// It grants topology management and nothing else. There is no permission here
// to publish an invocation, consume an event, or write the control bucket: a
// bootstrap credential provisions the substrate, then the runtime and
// operator profiles use it. A credential that could both shape the topology
// and act inside it would collapse three profiles into one.
//
// Like RuntimePermissions, this returns a fresh value on every call so a
// caller mutating one issued profile can never affect another.
func BootstrapPermissions() jwt.Permissions {
	kvStateStream := "KV_" + natsnames.StateBucketName
	kvRoutesStream := "KV_" + natsnames.RoutesBucketName
	kvControlStream := "KV_" + natsnames.ControlBucketName

	return jwt.Permissions{
		Pub: jwt.Permission{Allow: jwt.StringList{
			"$JS.API.INFO",
			// Stream and consumer management for the streams a deployment
			// owns, named individually rather than by wildcard so this
			// credential cannot reshape a stream it does not own. No
			// STREAM.UPDATE: internal/adapter/natsadapter's provisioning
			// (verifyOrCreateStream/verifyOrCreateKeyValue) only ever
			// creates an absent stream or verifies an existing one's
			// config matches exactly — refusing, not repairing, a
			// mismatch — so this credential never actually updates a
			// stream and should not be able to.
			"$JS.API.STREAM.CREATE." + natsnames.EventStreamName,
			"$JS.API.STREAM.INFO." + natsnames.EventStreamName,
			"$JS.API.STREAM.CREATE." + natsnames.ControlStatusStreamName,
			"$JS.API.STREAM.INFO." + natsnames.ControlStatusStreamName,
			// Key-value buckets are streams named KV_<bucket>.
			"$JS.API.STREAM.CREATE." + kvStateStream,
			"$JS.API.STREAM.INFO." + kvStateStream,
			"$JS.API.STREAM.CREATE." + kvRoutesStream,
			"$JS.API.STREAM.INFO." + kvRoutesStream,
			"$JS.API.STREAM.CREATE." + kvControlStream,
			"$JS.API.STREAM.INFO." + kvControlStream,
		}},
		Sub: jwt.Permission{Allow: jwt.StringList{
			// Replies to its own JetStream API requests, nothing else.
			"_INBOX.>",
		}},
	}
}
