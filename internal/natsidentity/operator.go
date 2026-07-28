package natsidentity

import (
	"time"

	"github.com/nats-io/jwt/v2"

	"github.com/qunerve/qunerve/internal/natsnames"
)

// OperatorPermissions returns an operator badge's NATS permission grant:
// control-bucket writes and status reads, and nothing a sidecar or the
// bootstrap credential can already do.
//
// The distinction from RuntimePermissions is the point of having two
// profiles. A sidecar may read and watch the control bucket but never write
// it; an operator writes control keys but never provisions the topology that
// holds them — that is bootstrap's job alone, exercised once per deployment,
// not on every `qunerve ctl` invocation. Minting an operator badge with
// runtime permissions would leave it unable to do its job; minting it with
// bootstrap permissions would hand routine tooling the ability to reshape the
// deployment.
//
// Returns a fresh value on every call, matching RuntimePermissions and
// BootstrapPermissions: the returned value owns its own Allow/Deny slices, so
// a caller mutating one issued profile can never affect another.
func OperatorPermissions() jwt.Permissions {
	kvControlStream := "KV_" + natsnames.ControlBucketName

	return jwt.Permissions{
		Pub: jwt.Permission{Allow: jwt.StringList{
			"$JS.API.INFO",
			// The control bucket's put subject — this is the write runtime
			// permissions deliberately excludes.
			"$KV." + natsnames.ControlBucketName + ".>",
			"$JS.API.STREAM.INFO." + kvControlStream,
			"$JS.API.DIRECT.GET." + kvControlStream + ".>",
			// Status reads: an ephemeral consumer over the append-only
			// status stream every sidecar reports to. No STREAM.CREATE or
			// STREAM.UPDATE — an operator reads status and writes control
			// keys, it does not provision the streams that carry them.
			"$JS.API.STREAM.INFO." + natsnames.ControlStatusStreamName,
			"$JS.API.CONSUMER.CREATE." + natsnames.ControlStatusStreamName + ".*.>",
			"$JS.API.CONSUMER.MSG.NEXT." + natsnames.ControlStatusStreamName + ".*",
			"$JS.API.CONSUMER.DELETE." + natsnames.ControlStatusStreamName + ".*",
		}},
		Sub: jwt.Permission{Allow: jwt.StringList{
			"_INBOX.>",
		}},
		Resp: &jwt.ResponsePermission{MaxMsgs: 1, Expires: 2 * time.Second},
	}
}
