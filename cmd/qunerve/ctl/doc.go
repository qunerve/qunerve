// Package ctl implements `qunerve ctl`: validating a named operator identity
// and reporting how that operator's own project resolution turns out.
//
// It runs inside a project and consumes only material an authority already
// issued. It resolves issued paths and verifies badge signatures, and never
// reaches the packages holding signing keys, so nothing here can create or
// reissue the operator identity it inspects.
package ctl
