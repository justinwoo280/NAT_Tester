// Package mobileapi exposes a tiny, gomobile-friendly surface for the
// future Android app (separate repository).
//
// gomobile bind requires the exported API to use only a restricted set of
// types: bool, int/int8/int16/int32/int64 (uint variants are NOT
// supported), float32/float64, string, []byte, and structs/interfaces
// composed only of these. We therefore expose configuration and results as
// JSON strings and keep the function signatures very narrow.
//
// This package is intentionally a stub for stage 1 of the project; the
// Stage-2 Android repo will import it via `gomobile bind`.
package mobileapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/justinwoo280/NAT_Tester/pkg/logevt"
	"github.com/justinwoo280/NAT_Tester/pkg/probe"
)

// ProbeOptions is the JSON-serializable input to Probe.
//
// All durations are milliseconds.
type ProbeOptions struct {
	LocalPort        int               `json:"local_port"`
	PacketTimeoutMs  int64             `json:"packet_timeout_ms"`
	Retries          int               `json:"retries"`
	RetryBackoffsMs  []int64           `json:"retry_backoffs_ms"`
	TotalTimeoutMs   int64             `json:"total_timeout_ms"`
	Servers          []probe.ServerSpec `json:"servers"`
	Software         string            `json:"software"`
}

// Probe runs a NAT probe with the given options and returns the report as
// a JSON string. The signature is intentionally simple to be
// gomobile-bindable.
func Probe(optionsJSON string) (reportJSON string, err error) {
	var opts ProbeOptions
	if uerr := json.Unmarshal([]byte(optionsJSON), &opts); uerr != nil {
		return "", errors.New("mobileapi: invalid options JSON: " + uerr.Error())
	}
	if len(opts.Servers) == 0 {
		return "", errors.New("mobileapi: at least one STUN server is required")
	}

	cfg := probe.DefaultConfig()
	cfg.LocalPort = opts.LocalPort
	if opts.PacketTimeoutMs > 0 {
		cfg.PacketTimeout = time.Duration(opts.PacketTimeoutMs) * time.Millisecond
	}
	if opts.Retries > 0 {
		cfg.Retries = opts.Retries
	}
	if len(opts.RetryBackoffsMs) > 0 {
		cfg.RetryBackoffs = make([]time.Duration, len(opts.RetryBackoffsMs))
		for i, ms := range opts.RetryBackoffsMs {
			cfg.RetryBackoffs[i] = time.Duration(ms) * time.Millisecond
		}
	}
	if opts.TotalTimeoutMs > 0 {
		cfg.TotalTimeout = time.Duration(opts.TotalTimeoutMs) * time.Millisecond
	}
	if opts.Software != "" {
		cfg.Software = opts.Software
	}
	cfg.Servers = opts.Servers

	rec := logevt.New(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	rep, err := probe.Run(context.Background(), cfg, rec)
	if err != nil {
		// Even on error we return the partial report.
		if rep == nil {
			return "", err
		}
	}
	out, jerr := json.Marshal(rep)
	if jerr != nil {
		return "", jerr
	}
	return string(out), nil
}
