package natsidentity

import (
	"time"

	"github.com/nats-io/jwt/v2"

	"github.com/qunerve/qunerve/internal/natsnames"
)

// RuntimePermissions returns the runtime user's NATS permission grant. It
// returns a fresh jwt.Permissions on every call — the returned value owns
// its own Allow/Deny slices, so a caller mutating one issued profile can
// never affect another.
func RuntimePermissions() jwt.Permissions {
	kvStateStream := "KV_" + natsnames.StateBucketName
	kvRoutesStream := "KV_" + natsnames.RoutesBucketName
	kvControlStream := "KV_" + natsnames.ControlBucketName

	return jwt.Permissions{
		Pub: jwt.Permission{Allow: jwt.StringList{
			"$JS.API.INFO",
			natsnames.InvokeSubjectPrefix + ">",
			natsnames.EventSubjectPrefix + ">",
			// Read-only existence check (js.Stream/js.KeyValue call
			// STREAM.INFO internally) — no STREAM.CREATE or STREAM.UPDATE:
			// topology is provisioned only by internal/broker.Bootstrap's
			// separate operator/bootstrap credential.
			"$JS.API.STREAM.INFO." + natsnames.EventStreamName,
			"$JS.API.CONSUMER.CREATE." + natsnames.EventStreamName + ".*.>",
			"$JS.API.CONSUMER.MSG.NEXT." + natsnames.EventStreamName + ".*",
			"$JS.ACK." + natsnames.EventStreamName + ".>",
			"$KV." + natsnames.StateBucketName + ".>",
			"$JS.API.DIRECT.GET." + kvStateStream + ".>",
			"$JS.API.STREAM.INFO." + kvStateStream,
			"$KV." + natsnames.RoutesBucketName + ".>",
			"$JS.API.STREAM.INFO." + kvRoutesStream,
			"$JS.API.CONSUMER.CREATE." + kvRoutesStream + ".*.>",
			"$JS.API.CONSUMER.MSG.NEXT." + kvRoutesStream + ".*",
			"$JS.API.CONSUMER.DELETE." + kvRoutesStream + ".*",
			// Control: read/watch-only — direct-get and
			// watch-consumer-creation subjects, deliberately no
			// "$KV.<bucket>.>" (that subject is itself the put operation)
			// and no STREAM.CREATE/UPDATE (topology is provisioned only by
			// ProvisionControlStore's separate operator credential).
			"$JS.API.STREAM.INFO." + kvControlStream,
			"$JS.API.DIRECT.GET." + kvControlStream + ".>",
			"$JS.API.CONSUMER.CREATE." + kvControlStream + ".*.>",
			"$JS.API.CONSUMER.MSG.NEXT." + kvControlStream + ".*",
			"$JS.API.CONSUMER.DELETE." + kvControlStream + ".*",
			// Status/audit reporting: a distinct, append-only publish
			// capability, separate from the
			// read/watch-only control-bucket grants above — a runtime
			// reports its own lifecycle and applied revisions here, but
			// still cannot write the control bucket itself.
			natsnames.ControlStatusSubjectPrefix + ">",
		}},
		Sub: jwt.Permission{Allow: jwt.StringList{
			"_INBOX.>",
			natsnames.InvokeSubjectPrefix + ">",
		}},
		Resp: &jwt.ResponsePermission{MaxMsgs: 1, Expires: 2 * time.Second},
	}
}
