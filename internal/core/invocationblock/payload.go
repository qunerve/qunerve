package invocationblock

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/qunerve/qunerve/internal/core/control"
)

// CurrentVersion is the only control.Envelope.Version this package accepts.
const CurrentVersion = 1

// Payload is the decoded, validated invocation-block envelope data.
type Payload struct {
	Deny bool
}

// wirePayload is the exact wire shape for envelope version 1:
// {"deny": <boolean>}. Deny is a pointer, not a plain bool, so DecodePayload
// can distinguish an explicit boolean from a missing key or a JSON null —
// both of which leave a plain bool field at its zero value with no decode
// error, which would otherwise make {}, {"deny": null}, and {"deny": false}
// indistinguishable.
type wirePayload struct {
	Deny *bool `json:"deny"`
}

// DecodePayload validates env and decodes its Data into Payload. It rejects,
// in order: an unsupported envelope version, an empty actor, an empty
// reason, a zero timestamp, and a data payload that is not exactly
// {"deny": <boolean>} — no unknown fields, no trailing JSON, no missing or
// null deny.
func DecodePayload(env control.Envelope) (Payload, error) {
	if env.Version != CurrentVersion {
		return Payload{}, fmt.Errorf("invocationblock: unsupported envelope version %d", env.Version)
	}
	if env.Actor == "" {
		return Payload{}, errors.New("invocationblock: empty actor")
	}
	if env.Reason == "" {
		return Payload{}, errors.New("invocationblock: empty reason")
	}
	if env.ChangedAt.IsZero() {
		return Payload{}, errors.New("invocationblock: zero changed_at")
	}

	dec := json.NewDecoder(bytes.NewReader(env.Data))
	dec.DisallowUnknownFields()
	var wire wirePayload
	if err := dec.Decode(&wire); err != nil {
		return Payload{}, fmt.Errorf("invocationblock: decode payload: %w", err)
	}
	if dec.More() {
		return Payload{}, errors.New("invocationblock: trailing data after payload")
	}
	if wire.Deny == nil {
		return Payload{}, errors.New("invocationblock: missing or null deny")
	}
	return Payload{Deny: *wire.Deny}, nil
}
