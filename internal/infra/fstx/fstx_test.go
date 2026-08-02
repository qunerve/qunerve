package fstx

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBeginCreatesSetupTree(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")

	tx, err := Begin(root)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	defer tx.Close()

	for _, dir := range []string{root, filepath.Join(root, ".qunerve"), filepath.Join(root, ".qunerve", "setup"), filepath.Join(root, ".qunerve", "setup", "staging")} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if !info.IsDir() {
			t.Fatalf("%s is not a directory", dir)
		}
	}
	if _, err := os.Stat(filepath.Join(root, ".qunerve", "setup", "lock")); err != nil {
		t.Fatalf("stat lock file: %v", err)
	}
}

func TestBeginOnExistingRootReuseIsIdempotent(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")

	tx1, err := Begin(root)
	if err != nil {
		t.Fatalf("first Begin: %v", err)
	}
	if err := tx1.Close(); err != nil {
		t.Fatalf("close first Tx: %v", err)
	}

	tx2, err := Begin(root)
	if err != nil {
		t.Fatalf("second Begin on the same existing root: %v", err)
	}
	defer tx2.Close()
}

func TestStagePublishDirectory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")
	tx, err := Begin(root)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	defer tx.Close()

	staging, err := tx.Stage("project")
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staging, "qunerve.yaml"), []byte("name: amazon\n"), 0o600); err != nil {
		t.Fatalf("write staged content: %v", err)
	}

	target := filepath.Join(root, "project")
	if err := tx.Publish(staging, target); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(target, "qunerve.yaml"))
	if err != nil {
		t.Fatalf("read published file: %v", err)
	}
	if string(data) != "name: amazon\n" {
		t.Fatalf("published content = %q, want %q", data, "name: amazon\n")
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Fatalf("staging directory %s still exists after publish", staging)
	}
}

func TestPublishRefusesExistingTarget(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")
	tx, err := Begin(root)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	defer tx.Close()

	target := filepath.Join(root, "project")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatalf("pre-create target: %v", err)
	}

	staging, err := tx.Stage("project")
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := tx.Publish(staging, target); err == nil {
		t.Fatal("Publish over an existing target succeeded; want refusal")
	}
	if _, err := os.Stat(staging); err != nil {
		t.Fatalf("staging directory was removed despite a refused publish: %v", err)
	}
}

func TestPublishRefusesSymlinkInPath(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")
	tx, err := Begin(root)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	defer tx.Close()

	outside := t.TempDir()
	link := filepath.Join(root, "auth")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	staging, err := tx.Stage("bundle")
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	target := filepath.Join(link, "bundle")
	if err := tx.Publish(staging, target); err == nil {
		t.Fatal("Publish through a symlinked path component succeeded; want refusal")
	}
	if _, err := os.Lstat(filepath.Join(outside, "bundle")); err == nil {
		t.Fatal("Publish followed the symlink and wrote outside the transaction root")
	}
}

func TestReplaceFileCreateThenUpdate(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")
	tx, err := Begin(root)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	defer tx.Close()

	target := filepath.Join(root, ".gitignore")
	if err := tx.ReplaceFile(target, []byte("/auth/\n"), 0o600); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := tx.ReplaceFile(target, []byte("/auth/\n/.qunerve/\n"), 0o600); err != nil {
		t.Fatalf("update: %v", err)
	}

	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(data) != "/auth/\n/.qunerve/\n" {
		t.Fatalf("content = %q, want the updated body", data)
	}
}

func TestReplaceFileRefusesSymlinkTarget(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")
	tx, err := Begin(root)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	defer tx.Close()

	outside := filepath.Join(t.TempDir(), "elsewhere")
	target := filepath.Join(root, ".gitignore")
	if err := os.Symlink(outside, target); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	if err := tx.ReplaceFile(target, []byte("data"), 0o600); err == nil {
		t.Fatal("ReplaceFile on a symlinked target succeeded; want refusal")
	}
	if _, err := os.Lstat(outside); err == nil {
		t.Fatal("ReplaceFile followed the symlink and wrote outside the transaction root")
	}
}

func TestBeginSweepsOrphanedStaging(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")
	tx1, err := Begin(root)
	if err != nil {
		t.Fatalf("first Begin: %v", err)
	}
	orphan, err := tx1.Stage("project")
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := os.WriteFile(filepath.Join(orphan, "marker"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write into orphaned staging: %v", err)
	}
	// Simulate a crash: the process exits without publishing or explicitly
	// cleaning up, so the staging entry is left behind when the lock is
	// released.
	if err := tx1.Close(); err != nil {
		t.Fatalf("close first Tx: %v", err)
	}

	tx2, err := Begin(root)
	if err != nil {
		t.Fatalf("second Begin: %v", err)
	}
	defer tx2.Close()

	entries, err := os.ReadDir(tx2.staging)
	if err != nil {
		t.Fatalf("read staging: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("staging still contains %d orphaned entries after Begin", len(entries))
	}
}

func TestBeginRefusesSymlinkedRoot(t *testing.T) {
	parent := t.TempDir()
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatalf("create elsewhere: %v", err)
	}
	root := filepath.Join(parent, "qunerve")
	if err := os.Symlink(elsewhere, root); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	if _, err := Begin(root); err == nil {
		t.Fatal("Begin on a symlinked root succeeded; want refusal")
	}
}

func TestBeginSerializesConcurrentTransactions(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")

	tx1, err := Begin(root)
	if err != nil {
		t.Fatalf("first Begin: %v", err)
	}

	second := make(chan struct{})
	go func() {
		tx2, err := Begin(root)
		if err != nil {
			t.Errorf("second Begin: %v", err)
			close(second)
			return
		}
		defer tx2.Close()
		close(second)
	}()

	select {
	case <-second:
		t.Fatal("second Begin returned before the first Tx was closed")
	case <-time.After(200 * time.Millisecond):
	}

	if err := tx1.Close(); err != nil {
		t.Fatalf("close first Tx: %v", err)
	}

	select {
	case <-second:
	case <-time.After(2 * time.Second):
		t.Fatal("second Begin did not proceed after the first Tx was closed")
	}
}
