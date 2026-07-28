package layout

import (
	"path/filepath"
	"strings"
	"testing"
)

// An actor name becomes a path element, so a crafted one must be refused
// before a path is built rather than sanitised afterwards.
func TestBadgeRefusesTraversalAndMalformedNames(t *testing.T) {
	dep := NewDeployment("/domain/deployment")

	for _, name := range []string{
		"", "..", "../escape", "a/b", `a\b`, "with space", "dot.name",
		strings.Repeat("x", 65),
	} {
		if _, err := dep.Badge(KindSidecar, name); err == nil {
			t.Errorf("Badge accepted invalid name %q", name)
		}
	}
}

func TestBadgeResolvesInsideItsKindDirectory(t *testing.T) {
	dep := NewDeployment("/domain/deployment")

	got, err := dep.Badge(KindSidecar, "api")
	if err != nil {
		t.Fatalf("Badge: %v", err)
	}
	want := filepath.Join("/domain/deployment", "badges", "sidecar", "api.badge")
	if got != want {
		t.Errorf("Badge = %q, want %q", got, want)
	}

	operator, err := dep.Badge(KindOperator, "local")
	if err != nil {
		t.Fatalf("Badge: %v", err)
	}
	if operator == got {
		t.Error("sidecar and operator badges of different kinds resolved to the same path")
	}
}

func TestBadgeRejectsUnknownKind(t *testing.T) {
	dep := NewDeployment("/domain/deployment")
	if _, err := dep.Badge(Kind("admin"), "api"); err == nil {
		t.Fatal("Badge accepted an unknown kind")
	}
}

func TestBadgeNameRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		filename string
		want     string
		ok       bool
	}{
		{"api.badge", "api", true},
		{"worker-1.badge", "worker-1", true},
		{"api.creds", "", false},
		{"api", "", false},
		{"..badge", "", false},
		{".badge", "", false},
	} {
		got, ok := BadgeName(tc.filename)
		if ok != tc.ok || got != tc.want {
			t.Errorf("BadgeName(%q) = (%q, %t), want (%q, %t)", tc.filename, got, ok, tc.want, tc.ok)
		}
	}
}

// The authority is a sibling of the deployment subtree, not a child of it.
// A project binds to the deployment root, so nothing it addresses descends
// into signing material.
func TestAuthorityIsNotBeneathDeployment(t *testing.T) {
	dom := NewDomain("/domain")
	auth := dom.Authority().Dir()
	dep := dom.Deployment().Dir()

	if strings.HasPrefix(auth, dep+string(filepath.Separator)) {
		t.Errorf("authority %q is beneath the deployment root %q", auth, dep)
	}
	if filepath.Dir(auth) != filepath.Dir(dep) {
		t.Errorf("authority %q and deployment %q are not siblings", auth, dep)
	}
}

func TestKeypairHoldsCertAndKeyTogether(t *testing.T) {
	dep := NewDeployment("/domain/deployment")
	kp := dep.BrokerKeypair()

	if filepath.Dir(kp.Cert()) != kp.Dir() || filepath.Dir(kp.Key()) != kp.Dir() {
		t.Error("certificate and key must live in the same directory so they can only be replaced as a unit")
	}
	for _, other := range []Keypair{dep.BrokerKeypairStaged(), dep.BrokerKeypairPrevious()} {
		if other.Dir() == kp.Dir() {
			t.Error("swap directories must be distinct from the live keypair")
		}
	}
}

func TestValidName(t *testing.T) {
	for _, name := range []string{"api", "worker-1", "a_b", "A1"} {
		if !ValidName(name) {
			t.Errorf("ValidName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", "a b", "a/b", "a.b", "a:b", strings.Repeat("x", 65)} {
		if ValidName(name) {
			t.Errorf("ValidName(%q) = true, want false", name)
		}
	}
}
