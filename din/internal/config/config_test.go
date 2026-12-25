package config

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// loadWithRequiredEnvErr runs Load with the minimum required environment plus
// any extra overrides, returning Load's error for validation tests.
func loadWithRequiredEnvErr(t *testing.T, extra map[string]string) (Settings, error) {
	t.Helper()
	dir := t.TempDir()
	base := map[string]string{
		"DUCKLAKE_CATALOG_DSN": filepath.Join(dir, "meta.ducklake"),
		"DUCKLAKE_DATA_PATH":   filepath.Join(dir, "data"),
	}
	for k, v := range base {
		t.Setenv(k, v)
	}
	for k, v := range extra {
		t.Setenv(k, v)
	}
	return Load()
}

// loadWithRequiredEnv is loadWithRequiredEnvErr for the happy path — the
// wiring-level counterpart to the pure-function tests below, so a new
// setting's default and env override are both pinned.
func loadWithRequiredEnv(t *testing.T, extra map[string]string) Settings {
	t.Helper()
	s, err := loadWithRequiredEnvErr(t, extra)
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	return s
}

// NATS_DUPLICATE_WINDOW tunes the INGEST_RAW dedup horizon: it must exceed the
// slowest device's retry backoff after an unobserved publish success, or the
// retry lands outside the window and dedups nowhere (scale review #16).
func TestLoad_NATSDuplicateWindow(t *testing.T) {
	if got := loadWithRequiredEnv(t, nil).NATSDuplicateWindow; got != 2*time.Minute {
		t.Fatalf("default NATSDuplicateWindow = %v, want 2m", got)
	}
	if got := loadWithRequiredEnv(t, map[string]string{"NATS_DUPLICATE_WINDOW": "10m"}).NATSDuplicateWindow; got != 10*time.Minute {
		t.Fatalf("NATSDuplicateWindow override = %v, want 10m", got)
	}
}

// NATS_DUPLICATE_WINDOW must fit the stream it configures: nats-server
// hard-rejects a stream whose Duplicates exceeds MaxAge (48h for INGEST_RAW)
// at provisioning — a boot-time CrashLoop instead of a config error — and a
// zero or negative window would ask for no dedup at all. Reject both at load.
func TestLoad_NATSDuplicateWindowValidation(t *testing.T) {
	cases := []struct {
		name    string
		val     string
		wantErr bool
	}{
		{"upper bound (the raw MaxAge) is valid", "48h", false},
		{"above the raw MaxAge", "48h1s", true},
		{"zero", "0s", true},
		{"negative", "-1m", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadWithRequiredEnvErr(t, map[string]string{"NATS_DUPLICATE_WINDOW": tc.val})
			if (err != nil) != tc.wantErr {
				t.Fatalf("Load() with NATS_DUPLICATE_WINDOW=%s err = %v, wantErr %v", tc.val, err, tc.wantErr)
			}
		})
	}
}

// S3_KMS_KEY_ID must be a KMS ARN: DuckLake's S3 secret KMS_KEY_ID wants the full
// ARN form, so a bare key-id or typo is rejected at config load rather than 400ing
// at runtime (or CrashLooping the write tier).
func TestIsKMSKeyARN(t *testing.T) {
	for in, want := range map[string]bool{
		"arn:aws:kms:us-east-2:123456789012:key/abc-123":  true,
		"arn:aws:kms:us-east-2:123456789012:alias/my-key": true,
		"arn:aws-us-gov:kms:us-gov-west-1:1:key/x":        true,
		"arn:aws-cn:kms:cn-north-1:1:key/x":               true,
		"abc-123-bare-key-id":                             false,
		"alias/my-key":                                    false,
		"arn:aws:s3:::bucket":                             false, // ARN but not KMS
		"":                                                false,
	} {
		if got := isKMSKeyARN(in); got != want {
			t.Errorf("isKMSKeyARN(%q) = %v, want %v", in, got, want)
		}
	}
}

// ConsumerStaleness must stay below SnapshotKeep. Otherwise a consumer can be
// un-reported for longer than snapshots are retained, so the expiry floor can
// never protect its cursor and ranges it hasn't read are reclaimed (SR-15).
func TestValidateMaintenance_StalenessBelowSnapshotKeep(t *testing.T) {
	cases := []struct {
		name      string
		staleness time.Duration
		keep      time.Duration
		wantErr   bool
	}{
		{"below is valid", time.Hour, 72 * time.Hour, false},
		{"equal is invalid", 72 * time.Hour, 72 * time.Hour, true},
		{"above is invalid", 96 * time.Hour, 72 * time.Hour, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := Settings{LakeConsumerStaleness: tc.staleness, LakeSnapshotKeep: tc.keep}
			err := s.validateMaintenance()
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateMaintenance() err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// The /v2/documents settings: off without a JWKS URL; with one, dauth's
// issuer is required, the audience defaults to din and the CORS origins to
// the dev login and localhost:3000.
func TestLoadDocuments(t *testing.T) {
	const (
		issuer = "https://dauth.dev.dimo.org/exchange"
		jwks   = "https://dauth.dev.dimo.org/exchange/keys"
	)
	cases := []struct {
		name    string
		env     map[string]string
		wantErr bool
		check   func(t *testing.T, s Settings)
	}{
		{name: "off by default", check: func(t *testing.T, s Settings) {
			if s.DocumentsJWKSURL != "" {
				t.Fatalf("DocumentsJWKSURL = %q, want empty", s.DocumentsJWKSURL)
			}
		}},
		{name: "defaults", env: map[string]string{
			"DOCUMENTS_TOKEN_ISSUER_URL": issuer, "DOCUMENTS_TOKEN_JWK_KEY_SET_URL": jwks,
		}, check: func(t *testing.T, s Settings) {
			if s.DocumentsIssuerURL != issuer || s.DocumentsJWKSURL != jwks {
				t.Fatalf("issuer, JWKS = %q, %q", s.DocumentsIssuerURL, s.DocumentsJWKSURL)
			}
			if s.DocumentsAudience != "din" {
				t.Fatalf("audience = %q, want din", s.DocumentsAudience)
			}
			want := []string{"https://login.dev.dimo.org", "http://localhost:3000"}
			if strings.Join(s.DocumentsCORSOrigins, ",") != strings.Join(want, ",") {
				t.Fatalf("CORS origins = %v, want %v", s.DocumentsCORSOrigins, want)
			}
		}},
		{name: "set", env: map[string]string{
			"DOCUMENTS_TOKEN_ISSUER_URL": issuer, "DOCUMENTS_TOKEN_JWK_KEY_SET_URL": jwks,
			"DOCUMENTS_TOKEN_AUDIENCE": "din-const1", "DOCUMENTS_PUBLIC_URL": "https://din-attest.example",
			"DOCUMENTS_CORS_ORIGINS": " https://login.dimo.org , ,https://login.dev.dimo.org",
		}, check: func(t *testing.T, s Settings) {
			if s.DocumentsAudience != "din-const1" || s.DocumentsPublicURL != "https://din-attest.example" {
				t.Fatalf("audience, public URL = %q, %q", s.DocumentsAudience, s.DocumentsPublicURL)
			}
			if strings.Join(s.DocumentsCORSOrigins, ",") != "https://login.dimo.org,https://login.dev.dimo.org" {
				t.Fatalf("CORS origins = %v", s.DocumentsCORSOrigins)
			}
		}},
		{name: "JWKS without issuer", env: map[string]string{"DOCUMENTS_TOKEN_JWK_KEY_SET_URL": jwks}, wantErr: true},
		{name: "issuer without JWKS", env: map[string]string{"DOCUMENTS_TOKEN_ISSUER_URL": issuer}, wantErr: true},
		{name: "relative JWKS URL", env: map[string]string{
			"DOCUMENTS_TOKEN_ISSUER_URL": issuer, "DOCUMENTS_TOKEN_JWK_KEY_SET_URL": "/exchange/keys",
		}, wantErr: true},
		{name: "relative public URL", env: map[string]string{
			"DOCUMENTS_TOKEN_ISSUER_URL": issuer, "DOCUMENTS_TOKEN_JWK_KEY_SET_URL": jwks,
			"DOCUMENTS_PUBLIC_URL": "din-attest.example",
		}, wantErr: true},
		{name: "public URL with a path", env: map[string]string{
			"DOCUMENTS_TOKEN_ISSUER_URL": issuer, "DOCUMENTS_TOKEN_JWK_KEY_SET_URL": jwks,
			"DOCUMENTS_PUBLIC_URL": "https://din-attest.example/v2/documents",
		}, wantErr: true},
		{name: "wildcard origin", env: map[string]string{
			"DOCUMENTS_TOKEN_ISSUER_URL": issuer, "DOCUMENTS_TOKEN_JWK_KEY_SET_URL": jwks,
			"DOCUMENTS_CORS_ORIGINS": "*",
		}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{"DOCUMENTS_TOKEN_ISSUER_URL", "DOCUMENTS_TOKEN_JWK_KEY_SET_URL",
				"DOCUMENTS_TOKEN_AUDIENCE", "DOCUMENTS_PUBLIC_URL", "DOCUMENTS_CORS_ORIGINS"} {
				t.Setenv(k, tc.env[k])
			}
			var s Settings
			err := s.loadDocuments()
			if (err != nil) != tc.wantErr {
				t.Fatalf("loadDocuments() err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.check != nil {
				tc.check(t, s)
			}
		})
	}
}

func TestLoadErase(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		hard    time.Duration
		wantErr bool
		check   func(*testing.T, Settings)
	}{
		{name: "off by default", check: func(t *testing.T, s Settings) {
			if s.EraseDirectoryURL != "" {
				t.Errorf("EraseDirectoryURL = %q, want empty", s.EraseDirectoryURL)
			}
		}},
		{name: "defaults", env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example"}, check: func(t *testing.T, s Settings) {
			if s.EraseInterval != 30*time.Second || s.EraseSettle != 10*time.Minute {
				t.Errorf("interval/settle = %v/%v, want 30s/10m", s.EraseInterval, s.EraseSettle)
			}
		}},
		{name: "relative url", env: map[string]string{"ERASE_DIRECTORY_URL": "did.example"}, wantErr: true},
		{name: "settle below floor", env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example", "ERASE_SETTLE": "1m"}, wantErr: true},
		// Default hard cap 5m: 5m + the 5m flush timeout.
		{name: "old 8m floor refused", env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example", "ERASE_SETTLE": "8m"}, wantErr: true},
		{name: "just under floor", env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example", "ERASE_SETTLE": "9m59s"}, wantErr: true},
		{name: "settle at floor", env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example", "ERASE_SETTLE": "10m"}},
		// Hard cap 10m: the flush timeout caps at 5m, floor 15m.
		{name: "floor follows hard cap", hard: 10 * time.Minute,
			env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example", "ERASE_SETTLE": "14m"}, wantErr: true},
		{name: "at floor for a 10m hard cap", hard: 10 * time.Minute,
			env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example", "ERASE_SETTLE": "15m"}},
		// Hard cap 2m: 2m + the 4m flush timeout (hard+2m), floor 6m.
		{name: "flush timeout follows a small hard cap", hard: 2 * time.Minute,
			env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example", "ERASE_SETTLE": "5m59s"}, wantErr: true},
		{name: "at floor for a 2m hard cap", hard: 2 * time.Minute,
			env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example", "ERASE_SETTLE": "6m"}},
		// Hard cap 10s: hard+flush would be 2m20s; the floor never drops below hard + 3m.
		{name: "never below hard + 3m", hard: 10 * time.Second,
			env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example", "ERASE_SETTLE": "3m9s"}, wantErr: true},
		{name: "at hard + 3m for a 10s hard cap", hard: 10 * time.Second,
			env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example", "ERASE_SETTLE": "3m10s"}},
		{name: "trailing slash trimmed", env: map[string]string{"ERASE_DIRECTORY_URL": "http://did.svc:8080//"}, check: func(t *testing.T, s Settings) {
			if s.EraseDirectoryURL != "http://did.svc:8080" {
				t.Errorf("EraseDirectoryURL = %q, want no trailing slash", s.EraseDirectoryURL)
			}
		}},
		{name: "path kept, trailing slash trimmed", env: map[string]string{"ERASE_DIRECTORY_URL": "https://d.example/dir/"}, check: func(t *testing.T, s Settings) {
			if s.EraseDirectoryURL != "https://d.example/dir" {
				t.Errorf("EraseDirectoryURL = %q, want https://d.example/dir", s.EraseDirectoryURL)
			}
		}},
		{name: "bad interval", env: map[string]string{"ERASE_DIRECTORY_URL": "https://did.example", "ERASE_POLL_INTERVAL": "0s"}, wantErr: true},
		{name: "settle unchecked when off", env: map[string]string{"ERASE_SETTLE": "1m"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{"ERASE_DIRECTORY_URL", "ERASE_POLL_INTERVAL", "ERASE_SETTLE"} {
				t.Setenv(k, tc.env[k])
			}
			s := Settings{SinkMaxAgeHard: tc.hard}
			err := s.loadErase()
			if (err != nil) != tc.wantErr {
				t.Fatalf("loadErase() err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.check != nil {
				tc.check(t, s)
			}
		})
	}
}

// Integer knobs parse straight into the int/int64 they configure: a negative
// or out-of-range value fails at load instead of wrapping in a conversion.
func TestLoad_IntegerKnobsRejectOutOfRange(t *testing.T) {
	for _, tc := range []struct{ key, val string }{
		{"SINK_WORKERS", "-1"},
		{"DOCUMENT_SIZE_THRESHOLD", "18446744073709551615"},
		{"MAX_BODY_BYTES", "9223372036854775808"},
		{"EVENTS_MAX_BYTES", "-5"},
		{"LAKE_WRITER_CONNECTIONS", "abc"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			if _, err := loadWithRequiredEnvErr(t, map[string]string{tc.key: tc.val}); err == nil {
				t.Fatalf("%s=%s loaded, want an error", tc.key, tc.val)
			}
		})
	}
	s := loadWithRequiredEnv(t, map[string]string{
		"SINK_WORKERS":     "8",
		"MAX_BODY_BYTES":   "1048576",
		"NATS_REPLICAS":    "3",
		"EVENTS_MAX_BYTES": "0",
	})
	if s.SinkWorkers != 8 || s.MaxBodyBytes != 1<<20 || s.NATSReplicas != 3 || s.EventsMaxBytes != 0 {
		t.Fatalf("overrides not applied: workers=%d body=%d replicas=%d events=%d", s.SinkWorkers, s.MaxBodyBytes, s.NATSReplicas, s.EventsMaxBytes)
	}
}

func TestLoad_InflightBodyBudgets(t *testing.T) {
	s := loadWithRequiredEnv(t, nil)
	if s.MaxInflightBodyBytes != 128<<20 || s.MaxInflightDocumentBodyBytes != 16<<20 {
		t.Fatalf("defaults = %d / %d, want 128MiB / 16MiB", s.MaxInflightBodyBytes, s.MaxInflightDocumentBodyBytes)
	}
	s = loadWithRequiredEnv(t, map[string]string{"MAX_INFLIGHT_BODY_BYTES": "0", "MAX_INFLIGHT_DOCUMENT_BODY_BYTES": "0"})
	if s.MaxInflightBodyBytes != 0 || s.MaxInflightDocumentBodyBytes != 0 {
		t.Fatalf("0 did not disable: %d / %d", s.MaxInflightBodyBytes, s.MaxInflightDocumentBodyBytes)
	}
	if _, err := loadWithRequiredEnvErr(t, map[string]string{"MAX_INFLIGHT_DOCUMENT_BODY_BYTES": "abc"}); err == nil {
		t.Fatal("malformed MAX_INFLIGHT_DOCUMENT_BODY_BYTES loaded, want an error")
	}
}

// A source's share of the connection budget defaults to one full request
// (MAX_BODY_BYTES), follows MAX_BODY_BYTES when only that is set, and 0 turns
// the per-source cap off.
func TestLoad_InflightBodyBytesPerSource(t *testing.T) {
	s := loadWithRequiredEnv(t, nil)
	if s.MaxInflightBodyBytesPerSource != 32<<20 {
		t.Fatalf("default = %d, want MAX_BODY_BYTES (32 MiB)", s.MaxInflightBodyBytesPerSource)
	}
	s = loadWithRequiredEnv(t, map[string]string{"MAX_BODY_BYTES": "1048576"})
	if s.MaxInflightBodyBytesPerSource != 1<<20 {
		t.Fatalf("with MAX_BODY_BYTES=1MiB = %d, want 1 MiB", s.MaxInflightBodyBytesPerSource)
	}
	s = loadWithRequiredEnv(t, map[string]string{"MAX_INFLIGHT_BODY_BYTES_PER_SOURCE": "0"})
	if s.MaxInflightBodyBytesPerSource != 0 {
		t.Fatalf("0 did not disable: %d", s.MaxInflightBodyBytesPerSource)
	}
	s = loadWithRequiredEnv(t, map[string]string{"MAX_INFLIGHT_BODY_BYTES_PER_SOURCE": "67108864"})
	if s.MaxInflightBodyBytesPerSource != 64<<20 {
		t.Fatalf("override = %d, want 64 MiB", s.MaxInflightBodyBytesPerSource)
	}
	if _, err := loadWithRequiredEnvErr(t, map[string]string{"MAX_INFLIGHT_BODY_BYTES_PER_SOURCE": "-1"}); err == nil {
		t.Fatal("negative MAX_INFLIGHT_BODY_BYTES_PER_SOURCE loaded, want an error")
	}
}

func TestLoad_SourcesAdmissionBounds(t *testing.T) {
	s := loadWithRequiredEnv(t, nil)
	if s.SourcesMaxEventAge != 8760*time.Hour || s.SourcesMaxEvents != 1000 || s.SourcesKeyTTL != time.Minute {
		t.Fatalf("defaults = %s / %d / %s, want 8760h / 1000 / 1m", s.SourcesMaxEventAge, s.SourcesMaxEvents, s.SourcesKeyTTL)
	}
	s = loadWithRequiredEnv(t, map[string]string{"MAX_EVENT_AGE": "720h", "MAX_EVENTS_PER_REQUEST": "50", "SOURCES_KEY_TTL": "30s"})
	if s.SourcesMaxEventAge != 720*time.Hour || s.SourcesMaxEvents != 50 || s.SourcesKeyTTL != 30*time.Second {
		t.Fatalf("overrides = %s / %d / %s", s.SourcesMaxEventAge, s.SourcesMaxEvents, s.SourcesKeyTTL)
	}
	for _, tc := range []struct{ key, val string }{
		{"MAX_EVENT_AGE", "0s"}, {"MAX_EVENT_AGE", "-1h"}, {"MAX_EVENT_AGE", "year"},
		{"MAX_EVENTS_PER_REQUEST", "0"}, {"MAX_EVENTS_PER_REQUEST", "-1"}, {"MAX_EVENTS_PER_REQUEST", "many"},
		{"SOURCES_KEY_TTL", "0s"}, {"SOURCES_KEY_TTL", "-1m"},
		{"ALLOWABLE_TIME_SKEW", "-1m"},
	} {
		if _, err := loadWithRequiredEnvErr(t, map[string]string{tc.key: tc.val}); err == nil {
			t.Errorf("%s=%s loaded, want an error", tc.key, tc.val)
		}
	}
}

func TestLoad_SourcesRelayDIDs(t *testing.T) {
	if s := loadWithRequiredEnv(t, nil); len(s.SourcesRelayDIDs) != 0 {
		t.Fatalf("default = %v, want none", s.SourcesRelayDIDs)
	}
	s := loadWithRequiredEnv(t, map[string]string{"SOURCES_RELAY_DIDS": "did:dimo:a, did:web:b.example ,"})
	if want := []string{"did:dimo:a", "did:web:b.example"}; !slices.Equal(s.SourcesRelayDIDs, want) {
		t.Fatalf("list = %q, want %q", s.SourcesRelayDIDs, want)
	}
	// A list that holds no DID must not read as "any relay".
	for _, bad := range []string{"0xabc", "did:dimo:a,dimo:b", "did:", ",", " "} {
		if _, err := loadWithRequiredEnvErr(t, map[string]string{"SOURCES_RELAY_DIDS": bad}); err == nil {
			t.Errorf("SOURCES_RELAY_DIDS=%q loaded, want an error", bad)
		}
	}
}

func TestLoad_RelayEventLimit(t *testing.T) {
	s := loadWithRequiredEnv(t, nil)
	if s.RelayEventsPerSecond != 500 || s.RelayEventsBurst != 2000 {
		t.Fatalf("defaults = %v / %d, want 500 / 2000", s.RelayEventsPerSecond, s.RelayEventsBurst)
	}
	s = loadWithRequiredEnv(t, map[string]string{"RELAY_EVENTS_PER_SECOND": "50.5", "RELAY_EVENTS_BURST": "1000"})
	if s.RelayEventsPerSecond != 50.5 || s.RelayEventsBurst != 1000 {
		t.Fatalf("overrides = %v / %d", s.RelayEventsPerSecond, s.RelayEventsBurst)
	}
	// The burst must admit one full legal batch.
	s = loadWithRequiredEnv(t, map[string]string{"MAX_EVENTS_PER_REQUEST": "50", "RELAY_EVENTS_BURST": "50"})
	if s.RelayEventsBurst != 50 {
		t.Fatalf("burst = %d, want 50", s.RelayEventsBurst)
	}
	for _, env := range []map[string]string{
		{"RELAY_EVENTS_PER_SECOND": "0"}, {"RELAY_EVENTS_PER_SECOND": "-1"}, {"RELAY_EVENTS_PER_SECOND": "fast"},
		{"RELAY_EVENTS_PER_SECOND": "NaN"}, {"RELAY_EVENTS_PER_SECOND": "Inf"},
		{"RELAY_EVENTS_BURST": "0"}, {"RELAY_EVENTS_BURST": "-5"}, {"RELAY_EVENTS_BURST": "many"},
		{"RELAY_EVENTS_BURST": "999"},      // below MAX_EVENTS_PER_REQUEST (1000)
		{"MAX_EVENTS_PER_REQUEST": "3000"}, // above the default burst (2000)
		{"MAX_EVENTS_PER_REQUEST": "51", "RELAY_EVENTS_BURST": "50"},
	} {
		if _, err := loadWithRequiredEnvErr(t, env); err == nil {
			t.Errorf("%v loaded, want an error", env)
		}
	}
}

func TestLoad_MaxTempDirectorySize(t *testing.T) {
	if s := loadWithRequiredEnv(t, nil); s.LakeMaxTempDirectorySize != "" {
		t.Fatalf("default = %q, want empty", s.LakeMaxTempDirectorySize)
	}
	if s := loadWithRequiredEnv(t, map[string]string{"DUCKDB_MAX_TEMP_DIRECTORY_SIZE": "18GiB"}); s.LakeMaxTempDirectorySize != "18GiB" {
		t.Fatalf("got %q", s.LakeMaxTempDirectorySize)
	}
	_, err := loadWithRequiredEnvErr(t, map[string]string{"DUCKDB_MAX_TEMP_DIRECTORY_SIZE": "1'; --"})
	if err == nil || !strings.Contains(err.Error(), "DUCKDB_MAX_TEMP_DIRECTORY_SIZE") {
		t.Fatalf("err = %v", err)
	}
}
