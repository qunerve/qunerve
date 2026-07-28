package invocationblock

import "github.com/qunerve/qunerve/internal/core/control"

// DefaultRetryConfig is the invocation-block feature's fixed startup
// retry/backoff configuration — a package-level default, not an
// operator-tunable one. Limit and DeadlineMs are both 0: retry forever, no
// deadline, so a runtime waits indefinitely rather than come up unenforced.
var DefaultRetryConfig = control.RetryConfig{
	BackoffMs:    250,
	MaxBackoffMs: 30000,
}
