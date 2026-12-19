package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/DIMO-Network/node-services/din/internal/documents"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog"
)

// Defaults mirror the dis external-ingest listener settings.
const (
	DefaultConnectionAddr  = ":9443"
	DefaultAttestationAddr = ":9442"
	DefaultOpsAddr         = ":8080"
	DefaultTimeout         = 5 * time.Second
	// DefaultWriteTimeout bounds writing the response. It is DELIBERATELY larger than the
	// read/handler-in budget: an ingest handler may block up to the JetStream publish-ack
	// budget (cmd/din publishAckTimeout, 10s) before mapping a lost ack to 503+Retry-After,
	// so the socket write deadline must exceed that or the orderly backpressure response is
	// killed mid-write and the device sees a raw connection reset → retry storm (scale
	// review #5). Set > publishAckTimeout with margin.
	DefaultWriteTimeout = 15 * time.Second
	DefaultMaxBodyBytes = 32 << 20 // 32 MiB
	// DefaultIdleTimeout bounds how long a keep-alive connection may sit idle
	// between requests; without it an idle (or slow-trickle) connection is held
	// open indefinitely, tying up a goroutine/fd (slowloris-style exhaustion).
	DefaultIdleTimeout = 60 * time.Second
	// DefaultMaxHeaderBytes caps request header size (the net/http default is
	// 1 MiB); a tight bound blunts header-flood attacks on the ingest listeners.
	DefaultMaxHeaderBytes = 64 << 10 // 64 KiB
	// DocumentsPath is the one route the attestation listener serves: v2
	// documents, when DocumentsServerConfig.Documents is set.
	DocumentsPath = "/v2/documents"
)

// ConnectionConfig configures the mTLS connection ingest server.
type ConnectionConfig struct {
	// Addr is the listen address; defaults to ":9443".
	Addr string
	// TLSCertFile is the PEM-encoded server certificate.
	TLSCertFile string
	// TLSKeyFile is the PEM-encoded server private key.
	TLSKeyFile string
	// ClientCAFiles are PEM files holding the root CAs that client
	// certificates must chain to (mutual TLS is required).
	ClientCAFiles []string
	// Timeout bounds request READ (header+body); defaults to 5s.
	Timeout time.Duration
	// WriteTimeout bounds writing the response; defaults to DefaultWriteTimeout. It must
	// exceed the publish-ack budget so a slow-publish 503+Retry-After is writable (#5).
	WriteTimeout time.Duration
	// MaxBodyBytes caps request body size; defaults to 32 MiB.
	MaxBodyBytes int64
	// RateLimitRPS is the per-remote sustained request rate; <= 0 disables
	// rate limiting.
	RateLimitRPS float64
	// RateLimitBurst is the per-remote burst size; defaults to ceil(RPS).
	RateLimitBurst int
	// OnRateLimited counts a request the rate limit refused. May be nil.
	OnRateLimited func()
	// BodyBudget bounds the request-body bytes in flight on this listener; it
	// is not shared with the documents listener. Key its per-source cap on
	// CertSourceKey (the relay DID). Nil disables it.
	BodyBudget *httpmw.BodyBudget
	// Logger is used for middleware diagnostics; the zero value is silent.
	Logger zerolog.Logger
}

// DocumentsServerConfig configures the attestation listener (":9442"). Since
// v1 attestation was retired it serves one route, DocumentsPath, and answers
// every other path 410 Gone.
type DocumentsServerConfig struct {
	// Addr is the listen address; defaults to ":9442".
	Addr string
	// Timeout bounds request READ (header+body); defaults to 5s.
	Timeout time.Duration
	// WriteTimeout bounds writing the response; defaults to DefaultWriteTimeout. It must
	// exceed the publish-ack budget so a slow-publish 503+Retry-After is writable (#5).
	WriteTimeout time.Duration
	// RateLimitRPS is the per-remote sustained request rate; <= 0 disables
	// rate limiting.
	RateLimitRPS float64
	// RateLimitBurst is the per-remote burst size; defaults to ceil(RPS).
	RateLimitBurst int
	// OnRateLimited counts a request the rate limit refused. May be nil.
	OnRateLimited func()
	// BodyBudget bounds the request-body bytes in flight on this listener, so
	// unauthenticated slow bodies here cannot starve the mTLS relay port. It
	// charges only DocumentsPath requests. Nil disables it.
	BodyBudget *httpmw.BodyBudget
	// Logger is used for middleware diagnostics; the zero value is silent.
	Logger zerolog.Logger
	// Documents serves DocumentsPath: v2 documents, which carry a dauth
	// DPoP-bound token the handler checks itself and cap their own body. Nil
	// leaves the route off, so DocumentsPath answers 404.
	Documents http.Handler
}

// OpsConfig configures the operational HTTP server.
type OpsConfig struct {
	// Addr is the listen address; defaults to ":8080".
	Addr string
	// Ready, when non-nil, backs the /ready probe: /ready returns 503 until
	// Ready() returns true, so Kubernetes withholds traffic until the process
	// has finished wiring (NATS connected, streams ensured, lake attached).
	// /ping (liveness) stays an unconditional 200 so a busy-but-healthy pod is
	// never restarted. A nil Ready keeps /ready unconditionally 200 (back-compat).
	Ready func() bool
}

// NewConnectionServer builds the mTLS ingest server. Clients must present a
// certificate chaining to one of cfg.ClientCAFiles whose leaf names a relay
// DID as a URI SAN; that DID is injected into the request context and is
// available to handler via SourceFromContext. A certificate without one gets
// 403 (connection-license ingest is retired). Start it with
// srv.ListenAndServeTLS("", "") — the certificates are already loaded into
// srv.TLSConfig.
func NewConnectionServer(cfg ConnectionConfig, handler http.Handler) (*http.Server, error) {
	if cfg.Addr == "" {
		cfg.Addr = DefaultConnectionAddr
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}

	cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("loading server key pair: %w", err)
	}

	if len(cfg.ClientCAFiles) == 0 {
		return nil, fmt.Errorf("at least one client CA file is required for mutual TLS")
	}
	caPool, err := loadClientCAs(cfg.ClientCAFiles)
	if err != nil {
		return nil, err
	}

	// A request the rate limit refuses never reaches the handler, so it is
	// counted here as one din could not take.
	onLimited := func() {
		CountAdmit(OutcomeUnavailable)
		if cfg.OnRateLimited != nil {
			cfg.OnRateLimited()
		}
	}
	h := certSourceHandler(handler)
	h = tlsTelemetryHandler(h)
	h = maxBytesMiddleware(cfg.MaxBodyBytes)(h)
	h = cfg.BodyBudget.Middleware(cfg.MaxBodyBytes)(h)
	h = rateLimitMiddleware(cfg.RateLimitRPS, cfg.RateLimitBurst, CertSourceKey, onLimited)(h)
	h = observeMiddleware("connection")(h)
	h = recoverMiddleware(cfg.Logger)(h)

	return &http.Server{
		Addr:    cfg.Addr,
		Handler: h,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    caPool,
		},
		ReadTimeout:       cfg.Timeout,
		ReadHeaderTimeout: cfg.Timeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       DefaultIdleTimeout,
		MaxHeaderBytes:    DefaultMaxHeaderBytes,
	}, nil
}

// NewDocumentsServer builds the attestation listener. It serves
// DocumentsPath and nothing else: v1 attestation (a token-exchange Bearer JWT
// carrying ethereum_address, and a did:erc721 or did:ethr subject) is retired,
// and every other path gets 410 Gone, so a caller still sending v1
// attestations sees why instead of a bare 401 or 404.
func NewDocumentsServer(cfg DocumentsServerConfig) *http.Server {
	if cfg.Addr == "" {
		cfg.Addr = DefaultAttestationAddr
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}

	docs := cfg.Documents
	if docs == nil {
		docs = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "documents are not enabled on this node", http.StatusNotFound)
		})
	}
	h := routeDocuments(cfg.BodyBudget.Middleware(documents.MaxBodyBytes)(docs), http.HandlerFunc(retiredV1))
	h = rateLimitMiddleware(cfg.RateLimitRPS, cfg.RateLimitBurst, remoteIPKey, cfg.OnRateLimited)(h)
	h = observeMiddleware("documents")(h)
	h = recoverMiddleware(cfg.Logger)(h)

	return &http.Server{
		Addr:              cfg.Addr,
		Handler:           h,
		ReadTimeout:       cfg.Timeout,
		ReadHeaderTimeout: cfg.Timeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       DefaultIdleTimeout,
		MaxHeaderBytes:    DefaultMaxHeaderBytes,
	}
}

// RetiredV1Message is the 410 body for any path but DocumentsPath.
const RetiredV1Message = "v1 attestation is retired on this node; send documents to POST " + DocumentsPath

// retiredV1 answers every path that used to be v1 attestation.
func retiredV1(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, RetiredV1Message, http.StatusGone)
}

// routeDocuments sends exactly DocumentsPath to docs and everything else to
// other. It is a plain comparison, not a ServeMux, so there is no path
// cleaning or redirect.
func routeDocuments(docs, other http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == DocumentsPath {
			docs.ServeHTTP(w, r)
			return
		}
		other.ServeHTTP(w, r)
	})
}

// NewOpsServer builds the operational server exposing /ping, /ready, and
// Prometheus /metrics.
func NewOpsServer(cfg OpsConfig) *http.Server {
	if cfg.Addr == "" {
		cfg.Addr = DefaultOpsAddr
	}

	ok := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}
	ready := ok
	if cfg.Ready != nil {
		ready = func(w http.ResponseWriter, _ *http.Request) {
			if !cfg.Ready() {
				http.Error(w, "not ready", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ping", ok)
	mux.HandleFunc("/ready", ready)
	mux.Handle("/metrics", promhttp.Handler())

	return &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: DefaultTimeout,
		IdleTimeout:       DefaultIdleTimeout,
		MaxHeaderBytes:    DefaultMaxHeaderBytes,
	}
}

// loadClientCAs builds the client CA pool. Every PEM block in every file must
// be a CERTIFICATE that parses: AppendCertsFromPEM, and pem.Decode itself,
// silently skip a corrupt block (a damaged BEGIN or END marker included), so a typo in a second root (the ML-DSA root
// appended next to the P-256 one) would otherwise start cleanly and refuse
// every device chained to it.
func loadClientCAs(files []string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, caFile := range files {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("reading client CA file %s: %w", caFile, err)
		}
		begins := bytes.Count(pemBytes, []byte("-----BEGIN "))
		ends := bytes.Count(pemBytes, []byte("-----END "))
		n := 0
		for rest := pemBytes; ; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			n++
			if block.Type != "CERTIFICATE" {
				return nil, fmt.Errorf("client CA file %s: PEM block %d is %q, not a CERTIFICATE", caFile, n, block.Type)
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("client CA file %s: PEM block %d: %w", caFile, n, err)
			}
			pool.AddCert(cert)
		}
		if n == 0 {
			return nil, fmt.Errorf("no client CA certificates found in %s", caFile)
		}
		if n != begins || n != ends {
			return nil, fmt.Errorf("client CA file %s: %d BEGIN markers, %d END markers and %d decoded PEM blocks must all match; a block is corrupt", caFile, begins, ends, n)
		}
	}
	return pool, nil
}
