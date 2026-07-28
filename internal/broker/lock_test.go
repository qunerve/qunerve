package broker

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLockSerializesConcurrentAcquisition proves two Lock calls against
// the same Workspace never hold their critical sections at the same
// time — the whole point of locking the project — rather than both
// succeeding immediately and letting their callers interleave.
func TestLockSerializesConcurrentAcquisition(t *testing.T) {
	ws := NewWorkspace(t.TempDir())

	var active int32
	var maxActive int32
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock, err := Lock(ws)
			if err != nil {
				t.Errorf("Lock() = %v, want success", err)
				return
			}
			defer unlock()

			n := atomic.AddInt32(&active, 1)
			for {
				m := atomic.LoadInt32(&maxActive)
				if n <= m || atomic.CompareAndSwapInt32(&maxActive, m, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			atomic.AddInt32(&active, -1)
		}()
	}
	wg.Wait()

	if maxActive != 1 {
		t.Fatalf("max concurrently-held locks = %d, want 1 (Lock did not actually serialize callers)", maxActive)
	}
}

// TestLockCanBeReacquiredAfterUnlock proves unlock genuinely releases
// the lock for a later caller, rather than Lock only ever succeeding
// once per Workspace.
func TestLockCanBeReacquiredAfterUnlock(t *testing.T) {
	ws := NewWorkspace(t.TempDir())

	unlock1, err := Lock(ws)
	if err != nil {
		t.Fatalf("first Lock() = %v, want success", err)
	}
	if err := unlock1(); err != nil {
		t.Fatalf("unlock() = %v, want success", err)
	}

	done := make(chan error, 1)
	go func() {
		unlock2, err := Lock(ws)
		if err != nil {
			done <- err
			return
		}
		done <- unlock2()
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second Lock() after unlock = %v, want success", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second Lock() never succeeded after the first was released")
	}
}
