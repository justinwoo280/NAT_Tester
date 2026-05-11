//go:build e2e

// Package e2e runs the actual `natprobe` binary against an in-process
// FakeSTUN server. It is gated by `-tags=e2e` because it depends on a
// pre-built binary at bin/natprobe (the Makefile target `test-e2e` builds
// it for you).
package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/justinwoo280/NAT_Tester/internal/testutil"
)

// repoRoot finds the module root by walking up from the test file looking
// for a go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	dir := filepath.Dir(file)
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	t.Fatalf("could not locate module root from %s", file)
	return ""
}

func binaryPath(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(repoRoot(t), "bin", "natprobe")
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("binary not built at %s; run `make build` (or `make test-e2e`)", bin)
	}
	return bin
}

// writeTempConfig writes a temporary servers-yaml file pointing at the
// given fake STUN address, plus a default.yaml that uses tight timeouts.
// Returns paths and a cleanup func.
func writeTempConfig(t *testing.T, fake *testutil.FakeSTUN) (defaultCfg, serversCfg string, cleanup func()) {
	t.Helper()
	dir := t.TempDir()
	serversCfg = filepath.Join(dir, "servers.yaml")
	defaultCfg = filepath.Join(dir, "default.yaml")

	servers := fmt.Sprintf(`stun_servers:
  - host: %s
    port: %d
    behavior_capable: true
`, fake.PrimaryAddr.IP.String(), fake.PrimaryAddr.Port)
	if err := os.WriteFile(serversCfg, []byte(servers), 0o644); err != nil {
		t.Fatal(err)
	}

	def := fmt.Sprintf(`probe:
  local_port: 0
  packet_timeout_ms: 250
  retries: 2
  retry_backoff_ms: [50, 100]
  total_timeout_ms: 8000
  servers_file: %q
  parallel_servers: true
logging:
  format: text
  level: error
ai:
  enabled: false
`, serversCfg)
	if err := os.WriteFile(defaultCfg, []byte(def), 0o644); err != nil {
		t.Fatal(err)
	}
	return defaultCfg, serversCfg, func() {}
}

func runCLI(t *testing.T, bin string, args ...string) (stdout string, stderr string, exit int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var so, se strings.Builder
	cmd.Stdout = &so
	cmd.Stderr = &se
	err := cmd.Run()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return so.String(), se.String(), ee.ExitCode()
		}
		t.Fatalf("CLI run: %v", err)
	}
	return so.String(), se.String(), 0
}

// TestE2E_VersionExitsZero is the cheapest E2E health check.
func TestE2E_VersionExitsZero(t *testing.T) {
	bin := binaryPath(t)
	stdout, _, code := runCLI(t, bin, "version")
	if code != 0 {
		t.Errorf("exit code=%d", code)
	}
	if !strings.Contains(stdout, "natprobe") {
		t.Errorf("stdout=%q", stdout)
	}
}

// TestE2E_ProbeJSONAgainstFakeSTUN runs the full probe pipeline end to end
// against an in-process FakeSTUN, then validates the JSON report shape and
// key verdict fields.
func TestE2E_ProbeJSONAgainstFakeSTUN(t *testing.T) {
	bin := binaryPath(t)

	fake, cleanup, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: true,
		MappingMode:         "EIM",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	cfgPath, _, cfgCleanup := writeTempConfig(t, fake)
	defer cfgCleanup()

	deadline := time.After(20 * time.Second)
	done := make(chan struct{})
	var stdout, stderr string
	var code int
	go func() {
		stdout, stderr, code = runCLI(t, bin, "probe", "--json", "--config", cfgPath, "--log-level", "error")
		close(done)
	}()
	select {
	case <-done:
	case <-deadline:
		t.Fatalf("CLI did not exit in 20s")
	}
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}

	var rep map[string]any
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("parse JSON: %v\noutput=%s", err, stdout)
	}
	for _, key := range []string{"report_version", "started_at", "finished_at",
		"local", "classic", "behavior", "servers", "events"} {
		if _, ok := rep[key]; !ok {
			t.Errorf("report missing key %q", key)
		}
	}

	classic := rep["classic"].(map[string]any)
	if nt := classic["nat_type"].(string); nt == "Unknown" || nt == "" {
		t.Errorf("classic.nat_type=%q", nt)
	}
	beh := rep["behavior"].(map[string]any)
	if got := beh["mapping"].(string); got != "EIM" {
		t.Errorf("behavior.mapping=%q want EIM", got)
	}
	if got := beh["filtering"].(string); got != "EIF" {
		t.Errorf("behavior.filtering=%q want EIF", got)
	}
}
