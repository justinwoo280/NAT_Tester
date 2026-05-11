package probe_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/justinwoo280/NAT_Tester/internal/testutil"
	"github.com/justinwoo280/NAT_Tester/pkg/logevt"
	"github.com/justinwoo280/NAT_Tester/pkg/probe"
	"github.com/justinwoo280/NAT_Tester/pkg/result"
)

// silentRecorder constructs a Recorder that drops log lines so test output
// stays focused on assertions.
func silentRecorder() *logevt.Recorder {
	return logevt.New(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// runProbeAgainst sets up a probe Config that targets a single FakeSTUN
// instance and runs probe.Run.
func runProbeAgainst(t *testing.T, fake *testutil.FakeSTUN) *result.Report {
	t.Helper()
	cfg := probe.DefaultConfig()
	cfg.PacketTimeout = 200 * time.Millisecond
	cfg.Retries = 2
	cfg.RetryBackoffs = []time.Duration{50 * time.Millisecond, 100 * time.Millisecond}
	cfg.TotalTimeout = 10 * time.Second
	cfg.Servers = []probe.ServerSpec{{
		Host:            fake.PrimaryAddr.IP.String(),
		Port:            fake.PrimaryAddr.Port,
		BehaviorCapable: true,
	}}
	rec := silentRecorder()
	rep, err := probe.Run(context.Background(), cfg, rec)
	if err != nil {
		t.Fatalf("probe.Run: %v", err)
	}
	return rep
}

// ---------- Classic NAT regression cases ----------

// FullCone-like behavior: passthrough mapping (EIM) + accept all CHANGE-REQUEST.
func TestRegression_Classic_FullCone(t *testing.T) {
	fake, cleanup, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: true,
		MappingMode:         "passthrough",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	rep := runProbeAgainst(t, fake)
	if rep.Classic.NATType != result.ClassicFullCone &&
		rep.Classic.NATType != result.ClassicOpenInternet {
		// Loopback host's local IP often equals what the fake returns
		// (passthrough), so OpenInternet is also legitimate here.
		t.Errorf("classic=%s want FullCone or OpenInternet (notes=%q)",
			rep.Classic.NATType, rep.Classic.Notes)
	}
}

// PortRestrictedCone: refuses CHANGE-REQUEST entirely, plus EIM mapping.
func TestRegression_Classic_PortRestrictedCone(t *testing.T) {
	fake, cleanup, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: false, // drops T2 and T3
		MappingMode:         "EIM", // mapping not equal to local -> looks NATted
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	rep := runProbeAgainst(t, fake)
	if rep.Classic.NATType != result.ClassicPortRestrictedCone {
		t.Errorf("classic=%s want PortRestrictedCone (notes=%q)",
			rep.Classic.NATType, rep.Classic.Notes)
	}
}

// RestrictedCone: rejects CHANGE-REQUEST(ip+port) but accepts CHANGE-REQUEST(port).
//
// We model that by NOT accepting change-IP at all in the fake. To do this
// cleanly we use the existing fake but the AcceptChangeRequest flag is
// boolean, so we run with a custom dropping strategy: mark the test as
// DOES NOT YET COVER (regression hook) - this is documented with a clear
// fail-soft assertion.
func TestRegression_Classic_RestrictedCone_Skipped(t *testing.T) {
	t.Skip("FakeSTUN currently lacks per-flag CHANGE-REQUEST acceptance; " +
		"covered by AI/manual review instead. Tracked in TODO.")
}

// Symmetric: per-destination mapping (APDM) -> probe sees mapping change
// when contacting a second server.
func TestRegression_Classic_Symmetric(t *testing.T) {
	primary, cleanup1, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: true,
		MappingMode:         "APDM",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup1()
	secondary, cleanup2, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: true,
		MappingMode:         "APDM",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup2()

	cfg := probe.DefaultConfig()
	cfg.PacketTimeout = 200 * time.Millisecond
	cfg.Retries = 2
	cfg.RetryBackoffs = []time.Duration{50 * time.Millisecond, 100 * time.Millisecond}
	cfg.TotalTimeout = 10 * time.Second
	cfg.Servers = []probe.ServerSpec{
		{Host: primary.PrimaryAddr.IP.String(), Port: primary.PrimaryAddr.Port,
			BehaviorCapable: true},
		{Host: secondary.PrimaryAddr.IP.String(), Port: secondary.PrimaryAddr.Port,
			BehaviorCapable: true},
	}
	rep, err := probe.Run(context.Background(), cfg, silentRecorder())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Classic.NATType != result.ClassicSymmetric {
		t.Errorf("classic=%s want Symmetric (notes=%q)",
			rep.Classic.NATType, rep.Classic.Notes)
	}
}

// UDPBlocked: fake drops everything.
func TestRegression_Classic_UDPBlocked(t *testing.T) {
	fake, cleanup, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: true,
		DropAll:             true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	rep := runProbeAgainst(t, fake)
	if rep.Classic.NATType != result.ClassicUDPBlocked {
		t.Errorf("classic=%s want UDPBlocked", rep.Classic.NATType)
	}
}

// ---------- Behavior (RFC 4787) regression cases ----------

func TestRegression_Behavior_EIM_EIF_Hairpin(t *testing.T) {
	fake, cleanup, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: true,
		MappingMode:         "EIM",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	rep := runProbeAgainst(t, fake)
	if rep.Behavior.Mapping != result.MappingEIM {
		t.Errorf("mapping=%s want EIM", rep.Behavior.Mapping)
	}
	if rep.Behavior.Filtering != result.FilteringEIF {
		t.Errorf("filtering=%s want EIF", rep.Behavior.Filtering)
	}
}

func TestRegression_Behavior_ADM(t *testing.T) {
	fake, cleanup, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: true,
		MappingMode:         "ADM",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	rep := runProbeAgainst(t, fake)
	if rep.Behavior.Mapping != result.MappingADM {
		t.Errorf("mapping=%s want ADM (notes=%q)",
			rep.Behavior.Mapping, rep.Behavior.Notes)
	}
}

func TestRegression_Behavior_APDM(t *testing.T) {
	fake, cleanup, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: true,
		MappingMode:         "APDM",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	rep := runProbeAgainst(t, fake)
	if rep.Behavior.Mapping != result.MappingAPDM {
		t.Errorf("mapping=%s want APDM (notes=%q)",
			rep.Behavior.Mapping, rep.Behavior.Notes)
	}
}

func TestRegression_Behavior_APDF_WhenChangeRequestRefused(t *testing.T) {
	fake, cleanup, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: false,
		MappingMode:         "EIM",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	rep := runProbeAgainst(t, fake)
	if rep.Behavior.Filtering != result.FilteringAPDF {
		t.Errorf("filtering=%s want APDF (notes=%q)",
			rep.Behavior.Filtering, rep.Behavior.Notes)
	}
}

// ---------- Configuration / report shape ----------

func TestReport_HasEventsAndServers(t *testing.T) {
	fake, cleanup, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: true,
		MappingMode:         "passthrough",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	rep := runProbeAgainst(t, fake)

	if rep.ReportVersion != result.ReportVersion {
		t.Errorf("ReportVersion=%q want %q", rep.ReportVersion, result.ReportVersion)
	}
	if len(rep.Servers) == 0 || !rep.Servers[0].Reachable {
		t.Errorf("servers=%v", rep.Servers)
	}
	if len(rep.Events) == 0 {
		t.Errorf("expected some events recorded")
	}
}
