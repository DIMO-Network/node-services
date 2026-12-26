package config

import (
	"strings"
	"testing"
	"time"
)

func TestSettingsValidate(t *testing.T) {
	valid := Settings{Port: 8080, GRPCPort: 8086, MonPort: 8888, DIMORegistryChainID: 137}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}

	cases := []struct {
		name string
		mut  func(*Settings)
	}{
		{"zero PORT", func(s *Settings) { s.Port = 0 }},
		{"negative PORT", func(s *Settings) { s.Port = -1 }},
		{"negative GRPC_PORT", func(s *Settings) { s.GRPCPort = -1 }},
		{"zero MON_PORT", func(s *Settings) { s.MonPort = 0 }},
		{"zero CHAIN_ID", func(s *Settings) { s.DIMORegistryChainID = 0 }},
		{"CORS origin with a path", func(s *Settings) { s.CORSAllowedOrigins = "https://login.dev.dimo.org/" }},
		{"CORS wildcard", func(s *Settings) { s.CORSAllowedOrigins = "*" }},
		{"CORS origin without a scheme", func(s *Settings) { s.CORSAllowedOrigins = "login.dev.dimo.org" }},
		{"CORS origin in upper case", func(s *Settings) { s.CORSAllowedOrigins = "https://Login.dev.dimo.org" }},
		{"DUCKLAKE_VERSION major only", func(s *Settings) { s.DuckLakeVersion = "1" }},
		{"DUCKLAKE_VERSION unknown minor", func(s *Settings) { s.DuckLakeVersion = "1.2" }},
		{"DUCKLAKE_VERSION pre-1.0", func(s *Settings) { s.DuckLakeVersion = "0.3" }},
		{"DUCKLAKE_VERSION v prefix", func(s *Settings) { s.DuckLakeVersion = "v1.0" }},
		{"DUCKLAKE_VERSION latest", func(s *Settings) { s.DuckLakeVersion = "latest" }},
		{"DUCKLAKE_VERSION trailing space", func(s *Settings) { s.DuckLakeVersion = "1.0 " }},
		{"RATE_LIMIT_RPS malformed", func(s *Settings) { s.RateLimitRPS = "twenty" }},
		{"RATE_LIMIT_RPS negative", func(s *Settings) { s.RateLimitRPS = "-1" }},
		{"RATE_LIMIT_BURST malformed", func(s *Settings) { s.RateLimitBurst = "4o" }},
		{"TRUSTED_PROXIES malformed", func(s *Settings) { s.TrustedProxies = "10.0.0.0/8,traefik" }},
		{"S3_KMS_KEY_ID bare key ID", func(s *Settings) { s.S3KMSKeyID = "1234abcd-12ab-34cd-56ef-1234567890ab" }},
		{"MAX_OPERATION_PAYLOAD_BYTES negative", func(s *Settings) { s.MaxOperationPayloadBytes = -1 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := valid
			c.mut(&s)
			if err := s.Validate(); err == nil {
				t.Errorf("%s: expected a validation error, got nil", c.name)
			}
		})
	}
}

func TestSettingsCORSOrigins(t *testing.T) {
	s := Settings{CORSAllowedOrigins: " https://login.dev.dimo.org , http://localhost:3000,"}
	got := s.CORSOrigins()
	want := []string{"https://login.dev.dimo.org", "http://localhost:3000"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("CORSOrigins() = %q, want %q", got, want)
	}
	s.Port, s.GRPCPort, s.MonPort, s.DIMORegistryChainID = 8080, 8086, 8888, 137
	if err := s.Validate(); err != nil {
		t.Fatalf("valid origins rejected: %v", err)
	}
	if got := (&Settings{}).CORSOrigins(); len(got) != 0 {
		t.Fatalf("unset CORS_ALLOWED_ORIGINS = %q, want none", got)
	}
}

// DUCKLAKE_VERSION guards the catalog shared with din, so a bad value must fail
// at config load, by name, instead of as a DuckLake ATTACH error in bootstrap.
func TestSettingsValidate_DuckLakeVersion(t *testing.T) {
	base := Settings{Port: 8080, GRPCPort: 8086, MonPort: 8888, DIMORegistryChainID: 137}
	for _, v := range []string{"", "1.0", "1.1"} {
		s := base
		s.DuckLakeVersion = v
		if err := s.Validate(); err != nil {
			t.Errorf("DUCKLAKE_VERSION %q rejected: %v", v, err)
		}
	}
	s := base
	s.DuckLakeVersion = "1.2"
	err := s.Validate()
	if err == nil || !strings.Contains(err.Error(), "DUCKLAKE_VERSION") || !strings.Contains(err.Error(), `"1.2"`) {
		t.Fatalf("want an error naming DUCKLAKE_VERSION and the bad value, got %v", err)
	}
}

func TestSettingsRateLimit(t *testing.T) {
	var s Settings
	rps, burst, err := s.RateLimit()
	if err != nil || rps != DefaultRateLimitRPS || burst != DefaultRateLimitBurst {
		t.Fatalf("unset: got %v/%d/%v, want the defaults", rps, burst, err)
	}
	s.RateLimitRPS = "0"
	if rps, _, err = s.RateLimit(); err != nil || rps != 0 {
		t.Fatalf(`"0": got %v/%v, want off`, rps, err)
	}
	s.RateLimitRPS, s.RateLimitBurst = "5", "12"
	if rps, burst, err = s.RateLimit(); err != nil || rps != 5 || burst != 12 {
		t.Fatalf("set: got %v/%d/%v", rps, burst, err)
	}
}

func TestSettingsStallTimeout(t *testing.T) {
	base := Settings{Port: 8080, GRPCPort: 8086, MonPort: 8888, DIMORegistryChainID: 137}
	for v, want := range map[string]time.Duration{"": 30 * time.Minute, "0": 0, "30m": 30 * time.Minute, "5m": 5 * time.Minute, "2h": 2 * time.Hour} {
		s := base
		s.MaterializerStallTimeout = v
		if err := s.Validate(); err != nil {
			t.Errorf("MATERIALIZER_STALL_TIMEOUT %q rejected: %v", v, err)
		}
		if got, _ := s.StallTimeout(); got != want {
			t.Errorf("StallTimeout(%q) = %v, want %v", v, got, want)
		}
	}
	for _, v := range []string{"4m", "-10m", "1s", "abc", "30"} {
		s := base
		s.MaterializerStallTimeout = v
		err := s.Validate()
		if err == nil || !strings.Contains(err.Error(), "MATERIALIZER_STALL_TIMEOUT") {
			t.Errorf("MATERIALIZER_STALL_TIMEOUT %q: want an error naming the setting, got %v", v, err)
		}
	}
}

func TestSettingsValidate_TempDirectorySizes(t *testing.T) {
	base := Settings{Port: 8080, GRPCPort: 8086, MonPort: 8888, DIMORegistryChainID: 137}
	ok := base
	ok.DuckDBMaxTempDirectorySize, ok.DuckDBQueryMaxTempDirectorySize = "18GiB", "4500MiB"
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid sizes rejected: %v", err)
	}
	for name, mut := range map[string]func(*Settings){
		"DUCKDB_MAX_TEMP_DIRECTORY_SIZE":       func(s *Settings) { s.DuckDBMaxTempDirectorySize = "lots" },
		"DUCKDB_QUERY_MAX_TEMP_DIRECTORY_SIZE": func(s *Settings) { s.DuckDBQueryMaxTempDirectorySize = "1'; --" },
	} {
		s := base
		mut(&s)
		err := s.Validate()
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestSettingsTagGrants(t *testing.T) {
	base := Settings{Port: 8080, GRPCPort: 8086, MonPort: 8888, DIMORegistryChainID: 137}
	all := base
	all.OrgHostURL, all.DauthURL, all.DID, all.KeyFile = "https://org.example", "https://dauth.example", "did:web:dq.example", "/keys/dq.pem"

	if on, err := base.TagGrantsEnabled(); err != nil || on {
		t.Errorf("none set: TagGrantsEnabled() = %v, %v, want off", on, err)
	}
	if err := all.Validate(); err != nil {
		t.Fatalf("all four set rejected: %v", err)
	}
	if on, err := all.TagGrantsEnabled(); err != nil || !on {
		t.Errorf("all set: TagGrantsEnabled() = %v, %v, want on", on, err)
	}

	// Some but not all is a dq that would refuse every tag grant without a word.
	for missing, unset := range map[string]func(*Settings){
		"ORG_HOST_URL": func(s *Settings) { s.OrgHostURL = "" },
		"DAUTH_URL":    func(s *Settings) { s.DauthURL = " " },
		"DQ_DID":       func(s *Settings) { s.DID = "" },
		"DQ_KEY_FILE":  func(s *Settings) { s.KeyFile = "" },
	} {
		s := all
		unset(&s)
		err := s.Validate()
		if err == nil || !strings.Contains(err.Error(), missing+" missing") {
			t.Errorf("without %s: want an error naming it as missing, got %v", missing, err)
		}
	}
	only := base
	only.OrgHostURL = "https://org.example"
	if err := only.Validate(); err == nil {
		t.Error("ORG_HOST_URL alone accepted")
	}
}

func TestSettingsTagGrantTTLs(t *testing.T) {
	base := Settings{Port: 8080, GRPCPort: 8086, MonPort: 8888, DIMORegistryChainID: 137}
	grant, refusal, err := base.TagGrantTTLs()
	if err != nil || grant != 10*time.Second || refusal != 10*time.Second {
		t.Errorf("defaults = %v, %v, %v, want 10s each", grant, refusal, err)
	}
	s := base
	s.TagGrantTTL, s.TagRefusalTTL = "3s", "5m"
	if err := s.Validate(); err != nil {
		t.Fatalf("valid TTLs rejected: %v", err)
	}
	if grant, refusal, _ := s.TagGrantTTLs(); grant != 3*time.Second || refusal != 5*time.Minute {
		t.Errorf("TagGrantTTLs() = %v, %v, want 3s, 5m", grant, refusal)
	}
	for _, v := range []string{"0", "-1s", "10", "ten", "5m1s", "1h"} {
		for name, set := range map[string]func(*Settings){
			"TAG_GRANT_TTL":   func(s *Settings) { s.TagGrantTTL = v },
			"TAG_REFUSAL_TTL": func(s *Settings) { s.TagRefusalTTL = v },
		} {
			s := base
			set(&s)
			err := s.Validate()
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s %q: want an error naming the setting, got %v", name, v, err)
			}
		}
	}
}
