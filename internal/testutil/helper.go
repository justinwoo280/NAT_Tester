package testutil

import (
	"errors"
	"testing"
)

// MustStartFakeSTUN starts a FakeSTUN with the given options and registers
// the cleanup with t.Cleanup. If the platform does not support multiple
// loopback addresses (macOS / Windows in their default config), the test
// is skipped rather than failed.
//
// Use this from any test that needs FakeSTUN; it removes the boilerplate of
// detecting the typed error in every caller.
func MustStartFakeSTUN(t *testing.T, opts FakeSTUNOptions) *FakeSTUN {
	t.Helper()
	fake, cleanup, err := StartFakeSTUN(opts)
	if errors.Is(err, ErrLoopbackUnavailable) {
		t.Skipf("FakeSTUN unavailable on this platform: %v", err)
	}
	if err != nil {
		t.Fatalf("StartFakeSTUN: %v", err)
	}
	t.Cleanup(cleanup)
	return fake
}
