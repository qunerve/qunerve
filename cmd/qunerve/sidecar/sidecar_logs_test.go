package sidecar

import (
	"bytes"
	"os"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a concurrency-safe io.Writer: tailFollow runs in its own
// goroutine (it never returns on its own — it follows until killed), so
// the test's polling loop and tailFollow's writes both touch this buffer
// from different goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestTailFollowStreamsAppendedBytes(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if _, err := f.WriteString("first\n"); err != nil {
		t.Fatal(err)
	}

	reader, err := os.Open(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	out := &syncBuffer{}
	// Consume what's there before following, mirroring cmdSidecarLogs's
	// initial io.Copy before it hands off to tailFollow.
	if _, err := out.buf.ReadFrom(reader); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "first\n" {
		t.Fatalf("initial read = %q, want %q", got, "first\n")
	}

	go tailFollow(reader, out) //nolint:errcheck // runs until the test process exits; nothing to assert on its return

	time.Sleep(50 * time.Millisecond)
	if _, err := f.WriteString("second\n"); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if out.String() == "first\nsecond\n" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("tailFollow did not pick up the appended line; got %q", out.String())
}
