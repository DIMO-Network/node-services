package config

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/internal/httpmw"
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

	// RegistryNetwork names the registry this process is, or mirrors: "prod",
	// or another name matching ^[a-z0-9-]{1,32}$. It is required. A genesis
	// made for another network is refused, so a mirror with the wrong one
	// halts on the first.
	RegistryNetwork string `yaml:"REGISTRY_NETWORK"`

	// RegistryRootKeys is the JSON list of the root keys that this process
	// trusts to sign registry entries (did.ParseRootPins), and
	// RegistryRootKeysFile a file that holds it. One of the two is required, on
	// a mirror too: nothing that the registry serves can replace it.
	RegistryRootKeys     string `yaml:"REGISTRY_ROOT_KEYS"`
	RegistryRootKeysFile string `yaml:"REGISTRY_ROOT_KEYS_FILE"`
	// RegistryEntriesFile holds the JSON list of the signed registry entries that
	// the deployment lists (did.DecodeSignedEntries). A registry requires it, and
	// accepts writes only while its store holds every one of them, and there is
	// one. It applies none itself, except to an in-memory store. A mirror gets
	// them from the registry.
	RegistryEntriesFile string `yaml:"REGISTRY_ENTRIES_FILE"`
	// ReceiptKeyKMSCiphertext is the 32-byte ML-DSA-65 seed of the registry's
	// receipt key, wrapped by KMS (the CiphertextBlob of GenerateDataKey, in
	// base64). ReceiptKeySeedFile is a file that holds such a seed in hex. It is
	// for a registry outside AWS and for local runs, and prod refuses it. A
	// registry takes exactly one of the two. A mirror signs no receipts and
	// refuses both.
	ReceiptKeyKMSCiphertext string `yaml:"RECEIPT_KEY_KMS_CIPHERTEXT"`
	ReceiptKeySeedFile      string `yaml:"RECEIPT_KEY_SEED_FILE"`

	// RootPins, RegistryEntries, WrappedReceiptKey and ReceiptKey are the parsed
	// forms LoadConfig fills in. ReceiptKey is nil without a seed file: whoever
	// needs the key of a WrappedReceiptKey has KMS unwrap it.
	RootPins          []did.RootPin     `yaml:"-"`
	RegistryEntries   []did.SignedEntry `yaml:"-"`
	WrappedReceiptKey []byte            `yaml:"-"`
	ReceiptKey        didkey.Signer     `yaml:"-"`

	// UpstreamURL, when set, runs the directory as a verified read-only
	// mirror of the central registry at that URL: it pulls GET /export,
	// checks every record against RegistryRootKeys and by the registry's own
	// rules, serves the read routes and refuses writes.
	UpstreamURL string `yaml:"UPSTREAM_URL"`
	// MirrorPollInterval is how often a caught-up mirror polls the upstream.
	MirrorPollInterval time.Duration `yaml:"MIRROR_POLL_INTERVAL"`
	// MirrorMaxLag is how long a mirror may go without confirming it holds
	// everything the upstream holds. Past it, every read is refused (503). A
	// poll that brings nothing for a third of it is dropped, so for one lost
	// connection to go unnoticed the poll interval must be less than a third.
	MirrorMaxLag time.Duration `yaml:"MIRROR_MAX_LAG"`

	// RateLimitRPS and RateLimitBurst limit the read routes
	// (GET /registry/entries and the GET /:did routes) per client address:
	// RateLimitRPS requests a second with bursts of RateLimitBurst. GET /export
	// has the same limit on buckets of its own, so that a mirror's other reads
	// do not hold up the export it follows.
	// WriteRateLimitRPS and WriteRateLimitBurst do the same for POST /:did,
	// on buckets of their own. Empty takes the default (reads 100 a second,
	// bursts of 200; writes 10 a second, bursts of 20); "0" requests a second
	// turns that limit off. Strings, so a malformed value fails LoadConfig
	// instead of reading as "off". Over a limit is 429 with Retry-After. The
	// limits are per pod.
	RateLimitRPS        string `yaml:"RATE_LIMIT_RPS"`
	RateLimitBurst      string `yaml:"RATE_LIMIT_BURST"`
	WriteRateLimitRPS   string `yaml:"WRITE_RATE_LIMIT_RPS"`
	WriteRateLimitBurst string `yaml:"WRITE_RATE_LIMIT_BURST"`
	// TrustedProxies are the peers (comma-separated CIDRs or addresses, such
	// as the ingress) whose X-Forwarded-For names the client address the
	// rate limits count by. Empty trusts no header: the TCP peer is the
	// client.
	TrustedProxies string `yaml:"TRUSTED_PROXIES"`

	// ReadLimit, WriteLimit and TrustedProxyPrefixes are the parsed forms
	// LoadConfig fills in. A Settings built by hand leaves them zero: no
	// limit and no trusted proxy.
	ReadLimit            RateLimit      `yaml:"-"`
	WriteLimit           RateLimit      `yaml:"-"`
	TrustedProxyPrefixes []netip.Prefix `yaml:"-"`
}

// RateLimit is one parsed per-client limit. PerSecond <= 0 is off.
type RateLimit struct {
	PerSecond float64
	Burst     int
}

// Rate limit defaults: generous for reads, which are what DID resolution
// does, and tighter for writes, which each verify a signed operation.
const (
	DefaultRateLimitRPS        = 100
	DefaultRateLimitBurst      = 200
	DefaultWriteRateLimitRPS   = 10
	DefaultWriteRateLimitBurst = 20
)

// Mirror defaults.
const (
	DefaultMirrorPollInterval = time.Second
	DefaultMirrorMaxLag       = 5 * time.Second
)

// DefaultMaxOperationsPerDID is MAX_OPERATIONS_PER_DID when it is not set.
const DefaultMaxOperationsPerDID = 1000

// Read reads a YAML settings file, which need not exist, and the environment
// variables that name a database and a registry. Those override the file when
// set. It checks nothing: LoadConfig does, for a server. A command that needs
// less calls the Load methods for what it needs.
func Read(path string) (*Settings, error) {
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

	for name, dst := range map[string]*string{"DATABASE_URL": &s.DatabaseURL, "REGISTRY_NETWORK": &s.RegistryNetwork, "UPSTREAM_URL": &s.UpstreamURL} {
		if v := os.Getenv(name); v != "" {
			*dst = v
		}
	}
	for name, dst := range map[string]*string{
		"REGISTRY_ROOT_KEYS":         &s.RegistryRootKeys,
		"REGISTRY_ROOT_KEYS_FILE":    &s.RegistryRootKeysFile,
		"REGISTRY_ENTRIES_FILE":      &s.RegistryEntriesFile,
		"RECEIPT_KEY_KMS_CIPHERTEXT": &s.ReceiptKeyKMSCiphertext,
		"RECEIPT_KEY_SEED_FILE":      &s.ReceiptKeySeedFile,
	} {
		if v, ok := os.LookupEnv(name); ok {
			*dst = v
		}
	}
	return s, nil
}

// DatabaseURL is the DATABASE_URL of the environment or, without one, of the
// settings file at path. It reads nothing else, so no other setting can be the
// reason that it fails: the freeze of a registry goes by it alone.
func DatabaseURL(path string) (string, error) {
	if v := os.Getenv("DATABASE_URL"); v != "" {
		return v, nil
	}
	var s struct {
		DatabaseURL string `yaml:"DATABASE_URL"`
	}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &s); err != nil {
			return "", fmt.Errorf("DATABASE_URL is not set, and %s cannot be read for it: %w", path, err)
		}
	}
	if s.DatabaseURL == "" {
		return "", errors.New("DATABASE_URL is required: the registry's database")
	}
	return s.DatabaseURL, nil
}

// LoadConfig reads a YAML settings file and returns the parsed Settings.
// Environment variables override YAML values when set.
func LoadConfig(path string) (*Settings, error) {
	s, err := Read(path)
	if err != nil {
		return nil, err
	}
	// Environment variable overrides.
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
	for _, e := range []struct {
		name string
		dst  *string
	}{
		{"RATE_LIMIT_RPS", &s.RateLimitRPS},
		{"RATE_LIMIT_BURST", &s.RateLimitBurst},
		{"WRITE_RATE_LIMIT_RPS", &s.WriteRateLimitRPS},
		{"WRITE_RATE_LIMIT_BURST", &s.WriteRateLimitBurst},
		{"TRUSTED_PROXIES", &s.TrustedProxies},
	} {
		if v, ok := os.LookupEnv(e.name); ok {
			*e.dst = v
		}
	}
	rps, burst, err := httpmw.ParseRateLimit(s.RateLimitRPS, s.RateLimitBurst, DefaultRateLimitRPS, DefaultRateLimitBurst)
	if err != nil {
		return nil, fmt.Errorf("RATE_LIMIT_RPS/RATE_LIMIT_BURST: %w", err)
	}
	s.ReadLimit = RateLimit{PerSecond: rps, Burst: burst}
	rps, burst, err = httpmw.ParseRateLimit(s.WriteRateLimitRPS, s.WriteRateLimitBurst, DefaultWriteRateLimitRPS, DefaultWriteRateLimitBurst)
	if err != nil {
		return nil, fmt.Errorf("WRITE_RATE_LIMIT_RPS/WRITE_RATE_LIMIT_BURST: %w", err)
	}
	s.WriteLimit = RateLimit{PerSecond: rps, Burst: burst}
	if s.TrustedProxyPrefixes, err = httpmw.ParseTrustedProxies(s.TrustedProxies); err != nil {
		return nil, fmt.Errorf("TRUSTED_PROXIES: %w", err)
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

	if err := s.LoadRoots(); err != nil {
		return nil, err
	}
	// A mirror gets the entries from the registry.
	if s.RegistryEntriesFile != "" || s.UpstreamURL == "" {
		if err := s.LoadEntries(); err != nil {
			return nil, err
		}
	}
	if err := s.LoadReceiptKey(); err != nil {
		return nil, err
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

// LoadRoots checks the network and fills in RootPins, the two that registry
// entries are judged by.
func (s *Settings) LoadRoots() error {
	if s.RegistryNetwork == "" {
		return errors.New("REGISTRY_NETWORK is required: prod, or the name of the network this registry serves")
	}
	if err := did.ValidateNetwork(s.RegistryNetwork); err != nil {
		return fmt.Errorf("REGISTRY_NETWORK: %w", err)
	}
	name, roots := "REGISTRY_ROOT_KEYS", []byte(s.RegistryRootKeys)
	switch {
	case s.RegistryRootKeys != "" && s.RegistryRootKeysFile != "":
		return errors.New("REGISTRY_ROOT_KEYS and REGISTRY_ROOT_KEYS_FILE are both set: set one")
	case s.RegistryRootKeysFile != "":
		var err error
		name = "REGISTRY_ROOT_KEYS_FILE"
		if roots, err = os.ReadFile(s.RegistryRootKeysFile); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	case s.RegistryRootKeys == "":
		return errors.New("REGISTRY_ROOT_KEYS or REGISTRY_ROOT_KEYS_FILE is required: the root keys that sign the registry's entries")
	}
	var err error
	if s.RootPins, err = did.ParseRootPins(roots); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}

	return nil
}

// LoadEntries fills in RegistryEntries.
func (s *Settings) LoadEntries() error {
	if s.RegistryEntriesFile == "" {
		return errors.New("REGISTRY_ENTRIES_FILE is required on a registry: the signed entries that its store must hold before it takes a write")
	}
	var err error
	if s.RegistryEntries, err = ReadEntries(s.RegistryEntriesFile); err != nil {
		return fmt.Errorf("REGISTRY_ENTRIES_FILE: %w", err)
	}
	return nil
}

// ReadEntries reads the list of signed registry entries in the file at path.
func ReadEntries(path string) ([]did.SignedEntry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return did.DecodeSignedEntries(data)
}

// LoadReceiptKey fills in WrappedReceiptKey or ReceiptKey. A registry without
// either passes: a command that signs no receipt needs none.
func (s *Settings) LoadReceiptKey() error {
	const wrapped, file = "RECEIPT_KEY_KMS_CIPHERTEXT", "RECEIPT_KEY_SEED_FILE"
	hasWrapped, hasFile := s.ReceiptKeyKMSCiphertext != "", s.ReceiptKeySeedFile != ""
	var err error
	switch {
	case s.UpstreamURL != "" && (hasWrapped || hasFile):
		name := wrapped
		if hasFile {
			name = file
		}
		return fmt.Errorf("%s is set on a mirror (UPSTREAM_URL): a mirror signs no receipts", name)
	case hasWrapped && hasFile:
		return fmt.Errorf("%s and %s are both set: set one", wrapped, file)
	case hasWrapped:
		if s.WrappedReceiptKey, err = base64.StdEncoding.DecodeString(strings.TrimSpace(s.ReceiptKeyKMSCiphertext)); err != nil {
			return fmt.Errorf("%s: it must be the CiphertextBlob of KMS GenerateDataKey in base64: %w", wrapped, err)
		}
	case hasFile:
		if s.RegistryNetwork == did.NetworkProd {
			return fmt.Errorf("%s is refused on the network prod: its receipt key is never stored unwrapped, set %s", file, wrapped)
		}
		if s.ReceiptKey, err = readReceiptKey(s.ReceiptKeySeedFile); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}
	return nil
}

// readReceiptKey reads the seed in the file at path. Its errors do not repeat
// what the file holds, nor the part that does not decode.
func readReceiptKey(path string) (didkey.Signer, error) {
	seed, err := ReadSeed(path)
	if err != nil {
		return nil, err
	}
	return ReceiptKeyFromSeed(seed)
}

// ReadSeed reads the ML-DSA seed that the file at path holds in hex.
func ReadSeed(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("it must hold %d bytes in hex and nothing else", mldsa.PrivateKeySize)
	}
	return seed, nil
}

// ReceiptKeyFromSeed returns the ML-DSA-65 key of seed, which signs receipts.
func ReceiptKeyFromSeed(seed []byte) (didkey.Signer, error) {
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("the seed of a receipt key is %d bytes, this is %d", mldsa.PrivateKeySize, len(seed))
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, errors.New("not an ML-DSA-65 seed")
	}
	return didkey.NewMLDSASigner(key)
}
