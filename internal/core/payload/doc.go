// Package payload owns the runtime's limits on what an application may
// send: how large a payload may be, and how much metadata may travel
// beside it.
//
// The limit is one figure for every routing path. An invocation may travel
// the broker or a direct peer connection, and those transports enforce
// different maximums; resolving a single policy against the smallest of
// them is what keeps a call's outcome from depending on routing state the
// application cannot see. Resolve computes that policy once, from the
// broker's advertised maximum rather than from configuration alone, since
// the broker a runtime connects to is not necessarily the one whose
// configuration it generated.
//
// WrapEngine enforces the policy. It belongs outside every routing
// decorator: a check placed inside the engine is skipped whenever a direct
// peer route exists, which would reintroduce exactly the routing-dependent
// behavior the single limit removes.
//
// Payloads are checked before serialization, on the sending side only.
// Because the resolved limit is the minimum across every hop, a message
// this runtime accepted under the current policy fits wherever it is sent.
// Values stored under a previous policy are returned unchanged: a limit on
// what an application may send is not a filter on what it may read back.
package payload
