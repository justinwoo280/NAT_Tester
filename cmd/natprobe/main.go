// Command natprobe is the NAT_Tester CLI.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/justinwoo280/NAT_Tester/pkg/ai"
	"github.com/justinwoo280/NAT_Tester/pkg/logevt"
	"github.com/justinwoo280/NAT_Tester/pkg/probe"
	"github.com/justinwoo280/NAT_Tester/pkg/result"
)

// Build-time injected via -ldflags; default values are used for `go run`
// and local development builds.
var (
	version = "dev"
	commit  = "none"
)

// fileConfig mirrors configs/default.yaml.
type fileConfig struct {
	Probe struct {
		LocalPort       int     `yaml:"local_port"`
		PacketTimeoutMs int64   `yaml:"packet_timeout_ms"`
		Retries         int     `yaml:"retries"`
		RetryBackoffMs  []int64 `yaml:"retry_backoff_ms"`
		TotalTimeoutMs  int64   `yaml:"total_timeout_ms"`
		ServersFile     string  `yaml:"servers_file"`
		ParallelServers bool    `yaml:"parallel_servers"`
	} `yaml:"probe"`
	Logging struct {
		Format string `yaml:"format"`
		Level  string `yaml:"level"`
	} `yaml:"logging"`
	AI struct {
		Enabled      bool   `yaml:"enabled"`
		BaseURL      string `yaml:"base_url"`
		APIKey       string `yaml:"api_key"`
		Model        string `yaml:"model"`
		Mode         string `yaml:"mode"`
		TimeoutMs    int64  `yaml:"timeout_ms"`
		StrictSchema bool   `yaml:"strict_schema"`
	} `yaml:"ai"`
}

func main() {
	root := &cobra.Command{
		Use:           "natprobe",
		Short:         "Detect NAT type and behavior via STUN (RFC 3489 + RFC 4787/5780)",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	var (
		configPath string
		jsonOut    bool
		aiEnable   bool
		logLevel   string
	)

	probeCmd := &cobra.Command{
		Use:   "probe",
		Short: "Run a NAT probe against a STUN server pool",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runProbe(cmd.Context(), configPath, jsonOut, aiEnable, logLevel)
		},
	}
	probeCmd.Flags().StringVar(&configPath, "config", "", "path to config YAML (overrides default search order)")
	probeCmd.Flags().BoolVar(&jsonOut, "json", false, "print the full report as JSON")
	probeCmd.Flags().BoolVar(&aiEnable, "ai", false, "also run AI analysis (overrides config)")
	probeCmd.Flags().StringVar(&logLevel, "log-level", "", "override log level: debug|info|warn|error")
	root.AddCommand(probeCmd)

	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("natprobe %s (commit %s)\n", version, commit)
		},
	})

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func runProbe(ctx context.Context, configPath string, jsonOut, aiOverride bool, logLevelFlag string) error {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return err
	}

	level := parseLevel(firstNonEmpty(logLevelFlag, cfg.Logging.Level, "info"))
	logger := buildLogger(cfg.Logging.Format, level)
	rec := logevt.New(logger)

	pcfg := probe.DefaultConfig()
	pcfg.LocalPort = cfg.Probe.LocalPort
	if cfg.Probe.PacketTimeoutMs > 0 {
		pcfg.PacketTimeout = time.Duration(cfg.Probe.PacketTimeoutMs) * time.Millisecond
	}
	if cfg.Probe.Retries > 0 {
		pcfg.Retries = cfg.Probe.Retries
	}
	if len(cfg.Probe.RetryBackoffMs) > 0 {
		pcfg.RetryBackoffs = make([]time.Duration, len(cfg.Probe.RetryBackoffMs))
		for i, ms := range cfg.Probe.RetryBackoffMs {
			pcfg.RetryBackoffs[i] = time.Duration(ms) * time.Millisecond
		}
	}
	if cfg.Probe.TotalTimeoutMs > 0 {
		pcfg.TotalTimeout = time.Duration(cfg.Probe.TotalTimeoutMs) * time.Millisecond
	}

	serversFile := cfg.Probe.ServersFile
	if serversFile == "" {
		serversFile = "configs/stun-servers.yaml"
	}
	servers, err := probe.LoadServersFile(serversFile)
	if err != nil {
		return fmt.Errorf("load servers (%s): %w", serversFile, err)
	}
	pcfg.Servers = servers

	rep, err := probe.Run(ctx, pcfg, rec)
	if err != nil && rep == nil {
		return err
	}

	// AI analysis (optional).
	aiOn := cfg.AI.Enabled || aiOverride
	if aiOn {
		key := cfg.AI.APIKey
		if env := os.Getenv("NATPROBE_AI_API_KEY"); env != "" {
			key = env
		}
		mode := ai.Mode(firstNonEmpty(cfg.AI.Mode, "chat"))
		client, cerr := ai.New(ai.Config{
			BaseURL:      cfg.AI.BaseURL,
			APIKey:       key,
			Model:        cfg.AI.Model,
			Mode:         mode,
			Timeout:      time.Duration(cfg.AI.TimeoutMs) * time.Millisecond,
			StrictSchema: cfg.AI.StrictSchema,
		})
		rep.AI = &result.AIBlock{Enabled: true, Model: cfg.AI.Model, Mode: string(mode)}
		if cerr != nil {
			rep.AI.Error = cerr.Error()
		} else {
			actx, cancel := context.WithTimeout(ctx, 60*time.Second)
			verdict, verr := client.Analyze(actx, rep)
			cancel()
			if verr != nil {
				rep.AI.Error = verr.Error()
			} else {
				rep.AI.Verdict = verdict
			}
		}
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	printHumanReport(rep)
	return nil
}

func loadConfig(explicit string) (*fileConfig, error) {
	candidates := []string{}
	if explicit != "" {
		candidates = append(candidates, explicit)
	} else {
		candidates = append(candidates, "configs/default.yaml")
		if home, err := os.UserHomeDir(); err == nil {
			candidates = append(candidates, filepath.Join(home, ".config", "nat_tester", "config.yaml"))
		}
	}
	cfg := &fileConfig{}
	for _, p := range candidates {
		// #nosec G304 -- path is either a user-supplied --config flag or
		// one of two well-known defaults; this is an intentional CLI feature.
		data, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse %s: %w", p, err)
		}
		return cfg, nil
	}
	if explicit != "" {
		return nil, fmt.Errorf("config not found: %s", explicit)
	}
	// No config file: use zero-value defaults.
	return cfg, nil
}

func parseLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func buildLogger(format string, level slog.Level) *slog.Logger {
	opts := &slog.HandlerOptions{Level: level}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func printHumanReport(r *result.Report) {
	fmt.Println("============ NAT Probe Report ============")
	fmt.Printf("Started : %s\n", r.StartedAt)
	fmt.Printf("Finished: %s\n", r.FinishedAt)
	fmt.Printf("Local   : iface=%q  ip=%s  src_port=%d (%s)\n",
		r.Local.Interface, r.Local.LocalIP, r.Local.SourcePort, r.Local.SourcePortStrategy)
	fmt.Println()

	fmt.Println("---- Classic (RFC 3489) ----")
	fmt.Printf("  NAT Type : %s\n", r.Classic.NATType)
	if r.Classic.Notes != "" {
		fmt.Printf("  Notes    : %s\n", r.Classic.Notes)
	}
	fmt.Println()

	fmt.Println("---- Behavior (RFC 4787/5780) ----")
	fmt.Printf("  Mapping     : %s\n", r.Behavior.Mapping)
	fmt.Printf("  Filtering   : %s\n", r.Behavior.Filtering)
	fmt.Printf("  Hairpinning : %s\n", r.Behavior.Hairpinning)
	if r.Behavior.Notes != "" {
		fmt.Printf("  Notes       : %s\n", r.Behavior.Notes)
	}
	fmt.Println()

	fmt.Println("---- STUN Servers ----")
	for _, s := range r.Servers {
		status := "unreachable"
		if s.Reachable {
			status = "ok"
		}
		fmt.Printf("  - %s:%d  [%s]  primary=%s  other=%s  change_req=%v\n",
			s.Host, s.Port, status, s.PrimaryAddr, s.OtherAddr, s.SupportsChangeRequest)
		if s.Error != "" {
			fmt.Printf("      error: %s\n", s.Error)
		}
	}
	fmt.Println()

	fmt.Printf("Events recorded: %d (use --json for full detail)\n", len(r.Events))

	if r.AI != nil && r.AI.Enabled {
		fmt.Println()
		fmt.Println("---- AI Verdict ----")
		if r.AI.Error != "" {
			fmt.Printf("  Error: %s\n", r.AI.Error)
		} else if r.AI.Verdict != nil {
			v := r.AI.Verdict
			fmt.Printf("  Classic   : %s\n", v.ClassicNATType)
			fmt.Printf("  Mapping   : %s\n", v.MappingBehavior)
			fmt.Printf("  Filtering : %s\n", v.FilteringBehavior)
			fmt.Printf("  Hairpin   : %s\n", v.Hairpinning)
			fmt.Printf("  Confidence: %.2f\n", v.Confidence)
			fmt.Printf("  Reasoning : %s\n", v.ReasoningSummary)
			if len(v.Anomalies) > 0 {
				fmt.Println("  Anomalies :")
				for _, a := range v.Anomalies {
					fmt.Printf("    - %s\n", a)
				}
			}
		}
	}
}
