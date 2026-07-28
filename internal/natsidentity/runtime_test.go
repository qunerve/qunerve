package natsidentity

import "testing"

// TestRuntimePermissionsIndependentAllocation guards against a future
// refactor that hoists the literal into a shared package-level var, which
// every caller would then alias — mutating one issued profile would
// silently affect every other one. Deliberately mutates an existing
// element by index rather than append: append can allocate a new backing
// array even when two calls originally shared one, which would let a
// faulty shared-slice implementation pass this test by accident.
func TestRuntimePermissionsIndependentAllocation(t *testing.T) {
	first := RuntimePermissions()
	second := RuntimePermissions()

	if len(first.Pub.Allow) == 0 || len(second.Pub.Allow) == 0 {
		t.Fatal("RuntimePermissions returned an empty Pub.Allow list")
	}

	original := second.Pub.Allow[0]
	first.Pub.Allow[0] = "sentinel"
	if second.Pub.Allow[0] != original {
		t.Fatalf("mutating one RuntimePermissions() result affected another: got %q, want %q", second.Pub.Allow[0], original)
	}
}
