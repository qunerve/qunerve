package control

import (
	"encoding/json"
	"time"
)

// Envelope is the shape stored at every key in the control bucket,
// regardless of which feature owns the key. Version lets a
// feature evolve Data without breaking runtimes still running older code —
// a runtime that doesn't recognize a version treats the key as malformed
// and keeps its last-known-good value, the same as any other decode
// failure.
type Envelope struct {
	Version   int             `json:"version"`
	Actor     string          `json:"actor"`
	Reason    string          `json:"reason"`
	ChangedAt time.Time       `json:"changed_at"`
	Data      json.RawMessage `json:"data"`
}
