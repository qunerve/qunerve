// Command qunerve is the sidecar daemon binary. Subcommand dispatch uses
// the standard library only; CLI frameworks are excluded by dependency
// policy.
//
// Each file groups one concern: main.go (argument parsing and subcommand
// dispatch), daemon.go (assembling and running the foreground sidecar),
// detach.go (`run --detach`: re-exec as a background instance), ps.go
// (`ps`/`list`: fleet status), logs.go (`logs`: tailing a background
// instance's log file), stop.go (`stop`: graceful termination with an
// optional force-kill escalation), restart.go (`restart`: stop plus
// detach), rm.go (`rm`: removing a stopped instance's tracked state).
package main
