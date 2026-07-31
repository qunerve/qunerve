// Package fstx stages and publishes filesystem changes to one Qunerve root.
//
// Content is built in a private staging directory and made visible with a
// single same-filesystem rename, so a caller that fails partway leaves the
// root at its prior state. Every owned path is checked with Lstat first: a
// symlink or substituted object is refused rather than followed.
//
// Begin locks an existing root at <root>/.qunerve/setup/, serializing
// concurrent callers and sweeping staging directories a crashed one left
// behind. BeginNewRoot creates a root that does not exist yet, which has
// nowhere inside itself to hold a lock; rather than writing lock state into
// the surrounding application directory, it lets the publishing rename decide
// the race, since renaming onto a non-empty directory fails. Losers report
// ErrRootAlreadyExists.
//
// fstx knows nothing about project, auth, or broker content. What is staged,
// and what it means, belongs to the caller.
package fstx
