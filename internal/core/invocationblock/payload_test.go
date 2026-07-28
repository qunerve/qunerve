package invocationblock

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/core/control"
)

func validEnvelope(data string) control.Envelope {
	return control.Envelope{
		Version:   CurrentVersion,
		Actor:     "operator:alice",
		Reason:    "incident INC-42",
		ChangedAt: time.Date(2026, 7, 12, 19, 0, 0, 0, time.UTC),
		Data:      json.RawMessage(data),
	}
}

func TestDecodePayloadAcceptsExactShape(t *testing.T) {
	for _, data := range []string{`{"deny":true}`, `{"deny":false}`} {
		payload, err := DecodePayload(validEnvelope(data))
		if err != nil {
			t.Fatalf("DecodePayload(%s): %v", data, err)
		}
		want := data == `{"deny":true}`
		if payload.Deny != want {
			t.Fatalf("DecodePayload(%s).Deny = %v, want %v", data, payload.Deny, want)
		}
	}
}

func TestDecodePayloadRejectsUnsupportedVersion(t *testing.T) {
	env := validEnvelope(`{"deny":true}`)
	env.Version = 2
	if _, err := DecodePayload(env); err == nil {
		t.Fatal("DecodePayload with unsupported version: want error, got nil")
	}
}

func TestDecodePayloadRejectsEmptyActor(t *testing.T) {
	env := validEnvelope(`{"deny":true}`)
	env.Actor = ""
	if _, err := DecodePayload(env); err == nil {
		t.Fatal("DecodePayload with empty actor: want error, got nil")
	}
}

func TestDecodePayloadRejectsEmptyReason(t *testing.T) {
	env := validEnvelope(`{"deny":true}`)
	env.Reason = ""
	if _, err := DecodePayload(env); err == nil {
		t.Fatal("DecodePayload with empty reason: want error, got nil")
	}
}

func TestDecodePayloadRejectsZeroChangedAt(t *testing.T) {
	env := validEnvelope(`{"deny":true}`)
	env.ChangedAt = time.Time{}
	if _, err := DecodePayload(env); err == nil {
		t.Fatal("DecodePayload with zero ChangedAt: want error, got nil")
	}
}

func TestDecodePayloadRejectsMalformedData(t *testing.T) {
	if _, err := DecodePayload(validEnvelope(`not json`)); err == nil {
		t.Fatal("DecodePayload with malformed data: want error, got nil")
	}
}

func TestDecodePayloadRejectsUnknownFields(t *testing.T) {
	if _, err := DecodePayload(validEnvelope(`{"deny":true,"extra":1}`)); err == nil {
		t.Fatal("DecodePayload with unknown field: want error, got nil")
	}
}

func TestDecodePayloadRejectsTrailingData(t *testing.T) {
	if _, err := DecodePayload(validEnvelope(`{"deny":true}{"deny":false}`)); err == nil {
		t.Fatal("DecodePayload with trailing JSON: want error, got nil")
	}
}

func TestDecodePayloadRejectsMissingDeny(t *testing.T) {
	if _, err := DecodePayload(validEnvelope(`{}`)); err == nil {
		t.Fatal("DecodePayload with missing deny: want error, got nil")
	}
}

func TestDecodePayloadRejectsNullDeny(t *testing.T) {
	if _, err := DecodePayload(validEnvelope(`{"deny":null}`)); err == nil {
		t.Fatal("DecodePayload with null deny: want error, got nil")
	}
}
