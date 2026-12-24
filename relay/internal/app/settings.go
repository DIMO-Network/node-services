package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/DIMO-Network/node-services/relay/internal/checks"
	"github.com/DIMO-Network/node-services/relay/internal/links"
)

// Settings are the environment's.
type Settings struct {
	Port     int    `env:"PORT" envDefault:"8080"`
	OpsPort  int    `env:"OPS_PORT" envDefault:"8888"`
	LogLevel string `env:"LOG_LEVEL" envDefault:"info"`

	// BaseURL is this API's public origin: the audience of identity tokens.
	BaseURL string `env:"BASE_URL"`
	// Origins are the browser origins that may call the API.
	Origins []string `env:"CORS_ORIGINS"`

	RelayDID string `env:"RELAY_DID"`
	// SigningKey is the P-256 private key of RelayDID's #signing, PKCS#8 or SEC 1 PEM.
	SigningKey string `env:"SIGNING_KEY"`

	DatabaseURL string `env:"DATABASE_URL"`

	KafkaBrokers []string `env:"KAFKA_BROKERS"`
	SignalsTopic string   `env:"SIGNALS_TOPIC" envDefault:"topic.device.signals"`
	EventsTopic  string   `env:"EVENTS_TOPIC" envDefault:"topic.device.events"`

	// NodeControlURL is node-control's in-cluster listener, IdentityURL
	// identity-api's GraphQL endpoint.
	NodeControlURL string `env:"NODE_CONTROL_INTERNAL_URL"`
	IdentityURL    string `env:"IDENTITY_API_URL"`
	DirectoryURL   string `env:"DIRECTORY_URL"`
	OrgHostURL     string `env:"ORG_HOST_URL"`

	// DauthURL is DIMO's dauth: where the relay signs in for the org host, and
	// whose sign-in tokens callers bring.
	DauthURL string `env:"DAUTH_URL"`
	// DauthIssuer and DauthJWKSURL default to DauthURL's /signin and /signin/keys.
	DauthIssuer  string `env:"DAUTH_ISSUER"`
	DauthJWKSURL string `env:"DAUTH_JWKS_URL"`

	// SessionClient is the one dex client whose sessions may connect a vehicle.
	SessionIssuer  string `env:"SESSION_ISSUER"`
	SessionJWKSURL string `env:"SESSION_JWKS_URL"`
	SessionClient  string `env:"SESSION_CLIENT_ID" envDefault:"node-relay"`

	ChainID        uint64 `env:"CHAIN_ID"`
	VehicleAddress string `env:"VEHICLE_NFT_ADDRESS"`

	MaxPerNode int `env:"MAX_VEHICLES_PER_NODE" envDefault:"1000"`
	// MaxTotal is what the org host's default limit for all nodes together carries.
	// Raise the two together (did-directory/docs/README.md, "Capacity").
	MaxTotal int `env:"MAX_VEHICLES" envDefault:"1500"`
}

// maxPerNode is what a node's din can check: each sending vehicle at the org
// host once a minute, at no more than 20 a second for one relay. The org host's own
// limit for a node carries 1,000 by default, the default of MaxPerNode, as the
// node's vt asks out of the same (did-directory/docs/README.md, "Capacity").
const maxPerNode = 1200

// Check refuses settings the relay can't run with, a placeholder DID included,
// and fills in the ones that follow from others.
func (s *Settings) Check() (*ecdsa.PrivateKey, error) {
	var errs []error
	need := func(name, v string) {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is not set", name))
		}
	}
	address := func(name string, v *string) {
		*v = strings.TrimRight(*v, "/")
		if u, err := url.Parse(*v); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s is not a URL", name))
		}
	}
	if !links.ValidDID(s.RelayDID) {
		errs = append(errs, fmt.Errorf("RELAY_DID %q is not a did:dimo; make one with dimocli create", s.RelayDID))
	}
	key, err := parseKey(s.SigningKey)
	if err != nil {
		errs = append(errs, fmt.Errorf("SIGNING_KEY: %w", err))
	}
	need("DATABASE_URL", s.DatabaseURL)
	need("SESSION_CLIENT_ID", s.SessionClient)
	need("SESSION_ISSUER", s.SessionIssuer)
	if len(s.KafkaBrokers) == 0 {
		errs = append(errs, errors.New("KAFKA_BROKERS is not set"))
	}
	address("BASE_URL", &s.BaseURL)
	address("NODE_CONTROL_INTERNAL_URL", &s.NodeControlURL)
	address("IDENTITY_API_URL", &s.IdentityURL)
	address("DIRECTORY_URL", &s.DirectoryURL)
	address("ORG_HOST_URL", &s.OrgHostURL)
	address("DAUTH_URL", &s.DauthURL)
	if s.DauthIssuer == "" {
		s.DauthIssuer = s.DauthURL + "/signin"
	}
	if s.DauthJWKSURL == "" {
		s.DauthJWKSURL = s.DauthURL + "/signin/keys"
	}
	address("DAUTH_JWKS_URL", &s.DauthJWKSURL)
	address("SESSION_JWKS_URL", &s.SessionJWKSURL)
	if s.ChainID == 0 {
		errs = append(errs, errors.New("CHAIN_ID is not set"))
	}
	if checks.Address(s.VehicleAddress) == "" {
		errs = append(errs, errors.New("VEHICLE_NFT_ADDRESS is not an address"))
	}
	if s.MaxPerNode < 1 || s.MaxPerNode > maxPerNode || s.MaxTotal < 1 {
		errs = append(errs, fmt.Errorf("MAX_VEHICLES_PER_NODE goes from 1 to %d, and MAX_VEHICLES from 1", maxPerNode))
	}
	return key, errors.Join(errs...)
}

// parseKey never puts the key in its error.
func parseKey(p string) (*ecdsa.PrivateKey, error) {
	b, _ := pem.Decode([]byte(p))
	if b == nil {
		return nil, errors.New("not a PEM private key")
	}
	k, err := x509.ParseECPrivateKey(b.Bytes)
	if err != nil {
		any, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		ec, ok := any.(*ecdsa.PrivateKey)
		if err != nil || !ok {
			return nil, errors.New("not an EC private key")
		}
		k = ec
	}
	if k.Curve != elliptic.P256() {
		return nil, errors.New("not a P-256 key")
	}
	return k, nil
}
