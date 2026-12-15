package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Settings holds all configuration for the did-directory service.
type Settings struct {
	Port                int    `yaml:"PORT"`
	MonitoringPort      int    `yaml:"MONITORING_PORT"`
	DatabaseURL         string `yaml:"DATABASE_URL"`
	LogLevel            string `yaml:"LOG_LEVEL"`
	MaxOperationsPerDID int    `yaml:"MAX_OPERATIONS_PER_DID"`
	ExportPageSize      int    `yaml:"EXPORT_PAGE_SIZE"`

	// UpstreamURL, when set, runs the directory as a verified read-only
	// mirror of the central registry at that URL: it pulls GET /export,
	// checks every operation as POST /:did does, serves the read routes and
	// refuses writes.
	UpstreamURL string `yaml:"UPSTREAM_URL"`
	// MirrorPollInterval is how often a caught-up mirror polls the upstream.
	MirrorPollInterval time.Duration `yaml:"MIRROR_POLL_INTERVAL"`
	// MirrorMaxLag is how long a mirror may go without confirming it holds
	// everything the upstream holds. Past it, every read goes to the
	// upstream, and is refused (503) when the upstream does not answer.
	MirrorMaxLag time.Duration `yaml:"MIRROR_MAX_LAG"`
}

// Mirror defaults.
const (
	DefaultMirrorPollInterval = time.Second
	DefaultMirrorMaxLag       = 5 * time.Second
)

// DefaultMaxOperationsPerDID is MAX_OPERATIONS_PER_DID when it is not set.
const DefaultMaxOperationsPerDID = 1000

// LoadConfig reads a YAML settings file and returns the parsed Settings.
// Environment variables override YAML values when set.
func LoadConfig(path string) (*Settings, error) {
	s := &Settings{
		Port:                8080,
		MonitoringPort:      8888,
		LogLevel:            "info",
		MaxOperationsPerDID: DefaultMaxOperationsPerDID,
		ExportPageSize:      100,
		MirrorPollInterval:  DefaultMirrorPollInterval,
		MirrorMaxLag:        DefaultMirrorMaxLag,
	}

	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, s); err != nil {
			return nil, err
		}
	}

	// Environment variable overrides.
	if v := os.Getenv("DATABASE_URL"); v != "" {
		s.DatabaseURL = v
	}
	if v := os.Getenv("PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			s.Port = p
		}
	}
	if v := os.Getenv("MONITORING_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			s.MonitoringPort = p
		}
	}
	if v := os.Getenv("LOG_LEVEL"); v != "" {
		s.LogLevel = v
	}
	if v := os.Getenv("MAX_OPERATIONS_PER_DID"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("MAX_OPERATIONS_PER_DID must be a positive integer, got %q", v)
		}
		s.MaxOperationsPerDID = n
	}
	if v := os.Getenv("EXPORT_PAGE_SIZE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("EXPORT_PAGE_SIZE must be a positive integer, got %q", v)
		}
		s.ExportPageSize = n
	}
	if v := os.Getenv("UPSTREAM_URL"); v != "" {
		s.UpstreamURL = v
	}
	for _, d := range []struct {
		name string
		dst  *time.Duration
	}{{"MIRROR_POLL_INTERVAL", &s.MirrorPollInterval}, {"MIRROR_MAX_LAG", &s.MirrorMaxLag}} {
		if v := os.Getenv(d.name); v != "" {
			n, err := time.ParseDuration(v)
			if err != nil {
				return nil, fmt.Errorf("%s must be a duration such as 5s, got %q", d.name, v)
			}
			*d.dst = n
		}
	}

	if s.UpstreamURL != "" {
		u, err := url.Parse(s.UpstreamURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("UPSTREAM_URL must be an http(s) URL, got %q", s.UpstreamURL)
		}
		s.UpstreamURL = strings.TrimRight(s.UpstreamURL, "/")
		if s.MirrorPollInterval <= 0 {
			return nil, fmt.Errorf("MIRROR_POLL_INTERVAL must be positive, got %s", s.MirrorPollInterval)
		}
		if s.MirrorMaxLag <= s.MirrorPollInterval {
			return nil, fmt.Errorf("MIRROR_MAX_LAG (%s) must be longer than MIRROR_POLL_INTERVAL (%s)", s.MirrorMaxLag, s.MirrorPollInterval)
		}
	}

	return s, nil
}
