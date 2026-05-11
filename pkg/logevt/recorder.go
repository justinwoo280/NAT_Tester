// Package logevt records structured network/STUN events produced by the
// probe and mirrors them to an slog logger. The Recorder is the canonical
// place to construct result.Event values - the probe code never builds them
// directly, ensuring every event is timestamped, ULID-stamped and logged
// once.
package logevt

import (
	"crypto/rand"
	"log/slog"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/justinwoo280/NAT_Tester/pkg/result"
)

// Recorder collects events and forwards them to an slog.Logger.
//
// The zero value is not usable; construct via New.
type Recorder struct {
	mu     sync.Mutex
	logger *slog.Logger
	events []result.Event
	entropy *ulid.MonotonicEntropy
}

// New creates a Recorder. If logger is nil, slog.Default() is used.
func New(logger *slog.Logger) *Recorder {
	if logger == nil {
		logger = slog.Default()
	}
	return &Recorder{
		logger:  logger,
		events:  make([]result.Event, 0, 64),
		entropy: ulid.Monotonic(rand.Reader, 0),
	}
}

// Record completes an event (assigning ID/TS if missing) and stores it.
// The completed event is returned for the caller's convenience.
func (r *Recorder) Record(e result.Event) result.Event {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now().UTC()
	if e.TS == "" {
		e.TS = now.Format(time.RFC3339Nano)
	}
	if e.ID == "" {
		e.ID = ulid.MustNew(ulid.Timestamp(now), r.entropy).String()
	}
	r.events = append(r.events, e)

	r.logger.Info("nat_event",
		slog.String("id", e.ID),
		slog.String("step", e.Step),
		slog.String("dir", e.Dir),
		slog.String("local", e.LocalAddr),
		slog.String("remote", e.RemoteAddr),
		slog.String("msg_type", e.MsgType),
		slog.String("txid", e.TxID),
		slog.Int64("rtt_ms", e.RTTMs),
		slog.String("note", e.Note),
	)
	return e
}

// Snapshot returns a copy of the recorded events in order.
func (r *Recorder) Snapshot() []result.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]result.Event, len(r.events))
	copy(out, r.events)
	return out
}

// Logger exposes the underlying slog logger so call sites can emit
// auxiliary (non-event) log lines using the same handler.
func (r *Recorder) Logger() *slog.Logger { return r.logger }
