//go:build smoke

// This file is built only with `-tags=smoke`. The smoke test suite is the
// fastest possible "does the binary import-cycle, the public API exist, and
// can the in-process pieces be wired up without panicking?" check.
//
// No real network egress, no fake servers; just exercise the API surface.

package probe_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/justinwoo280/NAT_Tester/pkg/logevt"
	"github.com/justinwoo280/NAT_Tester/pkg/probe"
)

// TestSmoke_DefaultConfig is a sanity check that DefaultConfig returns a
// runnable Config and that probe.Run rejects nil recorders & empty servers.
func TestSmoke_DefaultConfig(t *testing.T) {
	cfg := probe.DefaultConfig()
	if cfg.PacketTimeout <= 0 || cfg.Retries <= 0 {
		t.Errorf("default config invalid: %+v", cfg)
	}
}

func TestSmoke_RunRejectsBadInputs(t *testing.T) {
	rec := logevt.New(slog.New(slog.NewTextHandler(io.Discard, nil)))

	// nil recorder
	if _, err := probe.Run(context.Background(), probe.Config{}, nil); err == nil {
		t.Errorf("expected error on nil recorder")
	}
	// no servers
	if _, err := probe.Run(context.Background(), probe.Config{
		TotalTimeout: 100 * time.Millisecond,
	}, rec); err == nil {
		t.Errorf("expected error on empty servers")
	}
}
