package natsidentity

import (
	"strings"
	"testing"

	"github.com/nats-io/jwt/v2"

	"github.com/qunerve/qunerve/internal/natsnames"
)

// containsSubjectWith reports whether any Pub.Allow entry contains all of
// substrs. Used rather than exact-subject matching so these tests assert on
// the semantic content (put subject, provisioning verb, and so on) instead of
// pinning the full literal subject string.
func containsSubjectWith(perms jwt.Permissions, substrs ...string) bool {
	for _, subj := range perms.Pub.Allow {
		all := true
		for _, s := range substrs {
			if !strings.Contains(subj, s) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

func anySubjectContains(list jwt.StringList, substr string) bool {
	for _, subj := range list {
		if strings.Contains(subj, substr) {
			return true
		}
	}
	return false
}

// The three profiles are disjoint by design: a sidecar reads and watches, an
// operator writes control keys and reads status, and bootstrap provisions
// topology. None may do another's job — that is what keeps a compromised
// runtime unable to reshape the deployment and a compromised operator badge
// unable to provision it.

func TestOperatorCanWriteControlAndReadStatus(t *testing.T) {
	perms := OperatorPermissions()

	if !containsSubjectWith(perms, "$KV.", natsnames.ControlBucketName) {
		t.Error("operator permissions do not grant the control-bucket write (put) subject")
	}
	if !containsSubjectWith(perms, "CONSUMER.CREATE", natsnames.ControlStatusStreamName) {
		t.Error("operator permissions do not grant creating a consumer over the status stream")
	}
	if !containsSubjectWith(perms, "CONSUMER.MSG.NEXT", natsnames.ControlStatusStreamName) {
		t.Error("operator permissions do not grant reading the status stream")
	}
}

func TestOperatorCannotProvisionTopology(t *testing.T) {
	perms := OperatorPermissions()
	for _, verb := range []string{"STREAM.CREATE", "STREAM.UPDATE"} {
		if anySubjectContains(perms.Pub.Allow, verb) {
			t.Errorf("operator permissions grant %q — provisioning is bootstrap's job alone", verb)
		}
	}
}

func TestSidecarCannotWriteControlKeys(t *testing.T) {
	perms := RuntimePermissions()
	// The control bucket's put subject is exactly what an operator may use
	// and a sidecar must not: "$KV.<bucket>.>" with no further suffix beyond
	// the bucket name distinguishes it from the read-only
	// DIRECT.GET/STREAM.INFO/CONSUMER.* subjects the sidecar does hold.
	writeSubject := "$KV." + natsnames.ControlBucketName + "."
	for _, subj := range perms.Pub.Allow {
		if strings.HasPrefix(subj, writeSubject) {
			t.Errorf("sidecar (runtime) permissions grant the control-bucket write subject %q", subj)
		}
	}
	// It must still be able to read/watch the control bucket — the absence
	// above is a write restriction, not a blanket denial.
	if !containsSubjectWith(perms, "DIRECT.GET", natsnames.ControlBucketName) {
		t.Error("sidecar permissions unexpectedly lost read access to the control bucket")
	}
}

func TestBootstrapCanProvisionTopology(t *testing.T) {
	perms := BootstrapPermissions()
	for _, stream := range []string{
		natsnames.EventStreamName,
		natsnames.ControlStatusStreamName,
		"KV_" + natsnames.StateBucketName,
		"KV_" + natsnames.RoutesBucketName,
		"KV_" + natsnames.ControlBucketName,
	} {
		if !containsSubjectWith(perms, "STREAM.CREATE", stream) {
			t.Errorf("bootstrap permissions do not grant STREAM.CREATE for %s", stream)
		}
	}
}

// TestBootstrapCannotUpdateStreams is the non-blocker regression for
// dropping STREAM.UPDATE from BootstrapPermissions: internal/adapter/
// natsadapter's own provisioning (verifyOrCreateStream/
// verifyOrCreateKeyValue) only ever creates an absent stream or verifies
// an existing one's config matches, refusing rather than repairing a
// mismatch — it never issues a STREAM.UPDATE API call, so this credential
// must not be able to either.
func TestBootstrapCannotUpdateStreams(t *testing.T) {
	perms := BootstrapPermissions()
	if anySubjectContains(perms.Pub.Allow, "STREAM.UPDATE") {
		t.Error("bootstrap permissions grant STREAM.UPDATE — provisioning never updates a stream and should not be able to")
	}
}

// Bootstrap is deliberately not a portable runtime or control identity: it
// may provision, but it must not be able to act as a sidecar (publish
// invocations) or as an operator (write control keys) once the topology
// exists.
func TestBootstrapCannotActAsRuntimeOrOperator(t *testing.T) {
	perms := BootstrapPermissions()
	if anySubjectContains(perms.Pub.Allow, natsnames.InvokeSubjectPrefix) {
		t.Error("bootstrap permissions grant invocation publish rights")
	}
	writeSubject := "$KV." + natsnames.ControlBucketName + "."
	for _, subj := range perms.Pub.Allow {
		if strings.HasPrefix(subj, writeSubject) {
			t.Errorf("bootstrap permissions grant the control-bucket write subject %q", subj)
		}
	}
}

// Every profile returns a fresh value: mutating one issued profile's slices
// must never affect another call's result.
func TestPermissionProfilesHaveIndependentAllocations(t *testing.T) {
	for name, fn := range map[string]func() jwt.Permissions{
		"RuntimePermissions":   RuntimePermissions,
		"OperatorPermissions":  OperatorPermissions,
		"BootstrapPermissions": BootstrapPermissions,
	} {
		t.Run(name, func(t *testing.T) {
			first := fn()
			originalLen := len(first.Pub.Allow)
			first.Pub.Allow = append(first.Pub.Allow, "tampered.subject")

			second := fn()
			if len(second.Pub.Allow) != originalLen {
				t.Fatalf("%s: mutating one issued profile changed a later call's slice length (%d != %d)",
					name, len(second.Pub.Allow), originalLen)
			}
			for _, subj := range second.Pub.Allow {
				if subj == "tampered.subject" {
					t.Fatalf("%s: a later call observed a mutation made to an earlier issued profile", name)
				}
			}
		})
	}
}

// Live NATS authorization enforcement — that these subject grants actually
// permit and deny what they claim to against a running server — belongs to
// the live integration test suite, not here. These tests are static: they
// assert on the subject lists themselves.
