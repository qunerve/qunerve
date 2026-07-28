package invocationblock

import (
	"context"
	"errors"
	"testing"

	"github.com/qunerve/qunerve/internal/core/control"
)

func TestAdmissionPolicyDeniesGlobal(t *testing.T) {
	policy := Policy{Global: true, DeniedServices: map[string]struct{}{}}
	err := (AdmissionPolicy{}).Allow(context.Background(), policy,
		control.AdmissionRequest{ServiceName: "checkout"}, control.Freshness{})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("Allow() = %v, want ErrDenied", err)
	}
}

func TestAdmissionPolicyDeniesMatchingService(t *testing.T) {
	policy := Policy{DeniedServices: map[string]struct{}{"payment-service": {}}}
	err := (AdmissionPolicy{}).Allow(context.Background(), policy,
		control.AdmissionRequest{ServiceName: "payment-service"}, control.Freshness{})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("Allow() = %v, want ErrDenied", err)
	}
}

func TestAdmissionPolicyAllowsUnmatchedService(t *testing.T) {
	policy := Policy{DeniedServices: map[string]struct{}{"payment-service": {}}}
	err := (AdmissionPolicy{}).Allow(context.Background(), policy,
		control.AdmissionRequest{ServiceName: "checkout"}, control.Freshness{})
	if err != nil {
		t.Fatalf("Allow() = %v, want nil", err)
	}
}

func TestAdmissionPolicyRejectsUnexpectedPolicyType(t *testing.T) {
	err := (AdmissionPolicy{}).Allow(context.Background(), "not a Policy",
		control.AdmissionRequest{ServiceName: "checkout"}, control.Freshness{})
	if err == nil {
		t.Fatal("Allow() with unexpected policy type: want error, got nil")
	}
	if errors.Is(err, ErrDenied) {
		t.Fatal("Allow() with unexpected policy type should not be classified as ErrDenied")
	}
}
