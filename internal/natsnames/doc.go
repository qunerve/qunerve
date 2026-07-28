// Package natsnames is the single source of truth for Qunerve's
// wire-visible names — subjects, streams, and KV buckets — so every
// consumer (the adapter that provisions them, the permission profiles that
// grant access to them) references the same constant instead of a
// hand-copied literal.
package natsnames
