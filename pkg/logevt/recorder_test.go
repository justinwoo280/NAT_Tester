package logevt

import (
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/justinwoo280/NAT_Tester/pkg/result"
)

func newSilent() *Recorder {
	return New(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestRecordAssignsIDAndTS(t *testing.T) {
	r := newSilent()
	e := r.Record(result.Event{Step: "T1", Dir: "send"})
	if e.ID == "" {
		t.Errorf("ID was not assigned")
	}
	if e.TS == "" {
		t.Errorf("TS was not assigned")
	}
}

func TestSnapshotPreservesOrder(t *testing.T) {
	r := newSilent()
	for _, step := range []string{"a", "b", "c", "d"} {
		r.Record(result.Event{Step: step})
	}
	snap := r.Snapshot()
	if len(snap) != 4 {
		t.Fatalf("len=%d", len(snap))
	}
	for i, want := range []string{"a", "b", "c", "d"} {
		if snap[i].Step != want {
			t.Errorf("snap[%d]=%q want %q", i, snap[i].Step, want)
		}
	}
}

func TestRecordIsConcurrencySafe(t *testing.T) {
	r := newSilent()
	const goroutines, perG = 16, 64
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < perG; i++ {
				r.Record(result.Event{Step: "x"})
			}
		}()
	}
	wg.Wait()
	if got := len(r.Snapshot()); got != goroutines*perG {
		t.Errorf("event count=%d want %d", got, goroutines*perG)
	}

	// All ULIDs must be unique.
	seen := map[string]bool{}
	for _, e := range r.Snapshot() {
		if seen[e.ID] {
			t.Fatalf("duplicate event id: %s", e.ID)
		}
		seen[e.ID] = true
	}
}
