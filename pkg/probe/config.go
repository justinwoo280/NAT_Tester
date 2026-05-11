// Package probe implements the NAT detection state machine: classic
// (RFC 3489) and modern behavior (RFC 4787 / 5780) probes built on top of
// pkg/stun.
package probe

import (
	"errors"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// ServerSpec describes one STUN server entry from the YAML pool.
type ServerSpec struct {
	Host             string `yaml:"host"             json:"host"`
	Port             int    `yaml:"port"             json:"port"`
	BehaviorCapable  bool   `yaml:"behavior_capable" json:"behavior_capable"`
}

// ServersFile mirrors configs/stun-servers.yaml.
type ServersFile struct {
	StunServers []ServerSpec `yaml:"stun_servers"`
}

// Config is the per-run probe configuration.
type Config struct {
	LocalPort        int
	PacketTimeout    time.Duration
	Retries          int
	RetryBackoffs    []time.Duration
	TotalTimeout     time.Duration
	Servers          []ServerSpec
	ParallelServers  bool   // currently informational - probing is sequential per-server
	Software         string // STUN SOFTWARE attribute value
}

// DefaultConfig returns a Config with the documented defaults.
func DefaultConfig() Config {
	return Config{
		LocalPort:     0,
		PacketTimeout: 500 * time.Millisecond,
		Retries:       3,
		RetryBackoffs: []time.Duration{
			500 * time.Millisecond,
			1 * time.Second,
			2 * time.Second,
		},
		TotalTimeout:    30 * time.Second,
		ParallelServers: true,
		Software:        "NAT_Tester/0.1",
	}
}

// LoadServersFile reads a stun-servers.yaml file.
func LoadServersFile(path string) ([]ServerSpec, error) {
	// #nosec G304 -- path is provided by the caller (CLI flag or default
	// search list); reading it is the entire purpose of this function.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read servers file: %w", err)
	}
	var sf ServersFile
	if err := yaml.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("parse servers file: %w", err)
	}
	if len(sf.StunServers) == 0 {
		return nil, errors.New("no stun_servers in file")
	}
	return sf.StunServers, nil
}
