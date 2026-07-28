package invocationblock

import (
	"fmt"
	"strings"

	"github.com/qunerve/qunerve/internal/core/engine"
)

// WatchPrefix is the NATS KV watch pattern for the control-bucket prefix
// this feature owns: a wildcard, not a bare string prefix — kv.Watch treats
// its argument as a NATS subject pattern, where a trailing "." with nothing
// after it is not valid ("block." errors as an invalid key/subject); ">" is
// what actually matches every key under block.*.
const WatchPrefix = "block.>"

const (
	globalKey     = "block.global"
	servicePrefix = "block.service."
)

// Scope distinguishes a fleet-wide rule from a service-scoped one.
type Scope int

const (
	ScopeGlobal Scope = iota
	ScopeService
)

// Key is a parsed invocation-block control key.
type Key struct {
	Scope       Scope
	ServiceName string // set only when Scope == ScopeService
}

// ParseKey recognizes exactly block.global and block.service.<name>, erroring
// on anything else. <name> is validated with engine.ValidServiceName — the
// same grammar Register itself enforces, not just a non-empty check — so a
// key like block.service.UPPERCASE or block.service.bad.name is rejected as
// unparseable rather than silently resolving into a rule that could never
// match anything a real service registers under.
func ParseKey(raw string) (Key, error) {
	if raw == globalKey {
		return Key{Scope: ScopeGlobal}, nil
	}
	if name, ok := strings.CutPrefix(raw, servicePrefix); ok {
		if err := engine.ValidServiceName(name); err != nil {
			return Key{}, fmt.Errorf("invocationblock: key %q: %w", raw, err)
		}
		return Key{Scope: ScopeService, ServiceName: name}, nil
	}
	return Key{}, fmt.Errorf("invocationblock: unrecognized key %q", raw)
}
