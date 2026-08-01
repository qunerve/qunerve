package payload

// runtimeKeys are exactly the metadata keys the runtime itself injects: the
// engine's four wire-protocol keys and the W3C trace-context keys.
//
// They are matched exactly rather than by prefix. Classification decides
// which budget a key is charged to, so anything an application can name its
// way into is a way around the bound it was promised: a prefix match on
// "qunerve-" would let an application spend the runtime's budget by calling
// its keys "qunerve-anything".
var runtimeKeys = map[string]bool{
	"qunerve-method":         true,
	"qunerve-error":          true,
	"qunerve-unavailable":    true,
	"qunerve-denied":         true,
	"qunerve-caller":         true,
	"qunerve-invocation":     true,
	"qunerve-caller-service": true,
	"traceparent":            true,
	"tracestate":             true,
	"baggage":                true,
}

// droppableKeys are the runtime-injected keys that may be shed to fit the
// runtime budget, most expendable first. Only trace context appears: the
// engine's wire-protocol keys carry the invocation's outcome and dropping
// one would corrupt the exchange. They are bounded at their source instead.
var droppableKeys = []string{"baggage", "tracestate", "traceparent"}

// runtimeInjected reports whether key was placed in a metadata map by the
// runtime rather than by the application. Runtime-injected keys are held to
// their own budget: counting trace context against the application's bound
// would reject a caller for metadata it neither supplied nor controls.
func runtimeInjected(key string) bool { return runtimeKeys[key] }

// partition splits md into the application's keys and the runtime's. The
// returned maps alias no storage with md, so a caller may trim one without
// disturbing the other.
func partition(md map[string]string) (app, runtime map[string]string) {
	for k, v := range md {
		if runtimeInjected(k) {
			if runtime == nil {
				runtime = make(map[string]string)
			}
			runtime[k] = v
			continue
		}
		if app == nil {
			app = make(map[string]string)
		}
		app[k] = v
	}
	return app, runtime
}

// Truncate shortens s to at most n bytes, cutting on a rune boundary so the
// result stays valid UTF-8. It exists for the handler error string, which
// travels in the envelope and is otherwise unbounded: an error message that
// is too long is worth shortening, never worth failing a reply over.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// utf8RuneStart reports whether b begins a UTF-8 rune; continuation bytes
// match 0b10xxxxxx.
func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }
