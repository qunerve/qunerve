package fstx

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestBeginNewRootPublishesContent(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "qunerve")

	tx, err := BeginNewRoot(root)
	if err != nil {
		t.Fatalf("BeginNewRoot: %v", err)
	}
	staging := tx.RootStagingDir()
	if err := WriteNewFile(filepath.Join(staging, ".gitignore"), []byte("/auth/\n/.qunerve/\n"), 0o600); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	if err := os.Mkdir(filepath.Join(staging, "project"), 0o755); err != nil {
		t.Fatalf("mkdir project: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staging, "project", "qunerve.yaml"), []byte("name: amazon\n"), 0o600); err != nil {
		t.Fatalf("write project file: %v", err)
	}
	if err := tx.PublishRoot(); err != nil {
		t.Fatalf("PublishRoot: %v", err)
	}
	if err := tx.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := os.Stat(filepath.Join(root, ".gitignore")); err != nil {
		t.Fatalf("stat .gitignore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, ".qunerve")); err != nil {
		t.Fatalf("stat .qunerve: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "project", "qunerve.yaml"))
	if err != nil {
		t.Fatalf("read published project file: %v", err)
	}
	if string(data) != "name: amazon\n" {
		t.Fatalf("content = %q", data)
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Fatalf("staging directory %s still exists after publish", staging)
	}
}

func TestBeginNewRootRefusesExistingTarget(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "qunerve")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("pre-create root: %v", err)
	}

	if _, err := BeginNewRoot(root); !errors.Is(err, ErrRootAlreadyExists) {
		t.Fatalf("BeginNewRoot error = %v, want ErrRootAlreadyExists", err)
	}
}

func TestCloseWithoutPublishRootLeavesNoTrace(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "qunerve")

	tx, err := BeginNewRoot(root)
	if err != nil {
		t.Fatalf("BeginNewRoot: %v", err)
	}
	staging := tx.RootStagingDir()
	if err := os.WriteFile(filepath.Join(staging, "marker"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write into staging: %v", err)
	}
	if err := tx.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("root %s exists after an abandoned new-root transaction", root)
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Fatalf("staging directory %s still exists after Close without PublishRoot", staging)
	}
}

func TestCloseWithoutPublishRootLeavesNothingBesideRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "qunerve")

	tx, err := BeginNewRoot(root)
	if err != nil {
		t.Fatalf("BeginNewRoot: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tx.RootStagingDir(), "marker"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write into staging: %v", err)
	}
	if err := tx.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatalf("read parent: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("abandoned new-root transaction left %v beside root", names)
	}
}

// A new root has nowhere inside itself to hold a lock, and this package
// must not write lock state into the application directory that contains
// it. Mutual exclusion comes from the publishing rename instead: both
// callers stage independently, and exactly one rename wins.
func TestConcurrentBeginNewRootPublishesExactlyOneRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "qunerve")

	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tx, err := BeginNewRoot(root)
			if err != nil {
				errs[i] = err
				return
			}
			defer tx.Close()
			if err := WriteNewFile(filepath.Join(tx.RootStagingDir(), ".gitignore"), []byte("/auth/\n"), 0o600); err != nil {
				errs[i] = err
				return
			}
			errs[i] = tx.PublishRoot()
		}(i)
	}
	wg.Wait()

	published := 0
	for _, err := range errs {
		switch {
		case err == nil:
			published++
		case errors.Is(err, ErrRootAlreadyExists):
		default:
			t.Fatalf("unexpected error from a losing creator: %v", err)
		}
	}
	if published != 1 {
		t.Fatalf("%d concurrent creators published the root, want exactly 1 (errors: %v)", published, errs)
	}

	if _, err := os.Stat(filepath.Join(root, ".gitignore")); err != nil {
		t.Fatalf("published root is missing its staged content: %v", err)
	}
}

// The transaction primitive must never leave state in the application
// directory that happens to contain a Qunerve root: anything it writes
// there would show up in that repository's own git status.
func TestBeginNewRootWritesNoLockBesideRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "qunerve")

	tx, err := BeginNewRoot(root)
	if err != nil {
		t.Fatalf("BeginNewRoot: %v", err)
	}
	if err := WriteNewFile(filepath.Join(tx.RootStagingDir(), ".gitignore"), []byte("/auth/\n"), 0o600); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	if err := tx.PublishRoot(); err != nil {
		t.Fatalf("PublishRoot: %v", err)
	}
	if err := tx.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatalf("read parent: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "qunerve" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("parent directory holds %v, want only the published root", names)
	}
}
