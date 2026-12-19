package server

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog"
)

const (
	// certReloadInterval is how often, at most, a handshake rereads the
	// certificate, key and client CA files.
	certReloadInterval = 30 * time.Second
	// errLogInterval is how often, at most, a file that stays unloadable is
	// logged again (per kind: server certificate, client CAs).
	errLogInterval = 5 * time.Minute
)

// tlsCertNotAfter is the served certificate's expiry. dimo-node's
// DinTLSCertExpiring alert reads kind="server"; it changes only when a
// certificate loads, so a stuck rotation shows as the old expiry drawing near.
var tlsCertNotAfter = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Name: "din_tls_cert_not_after_seconds",
	Help: "NotAfter, in unix seconds, of the TLS certificate din serves. kind=server is the connection port (:9443) certificate.",
}, []string{"kind"})

// certReloader serves the connection port's server certificate and client CA
// pool from their files and picks up new ones without a restart. A handshake
// rereads the files at most every certReloadInterval (no goroutine, no
// fsnotify) and compares their bytes, so a Kubernetes secret volume's ..data
// symlink swap is seen like an in-place write. New material replaces the old
// only once it parses (a certificate together with a key that matches it), so
// a half-written file or a certificate whose key has not been written yet
// keeps the last good material serving; the failure is logged at most every
// errLogInterval.
type certReloader struct {
	certFile, keyFile string
	caFiles           []string
	now               func() time.Time
	log               zerolog.Logger
	notAfter          prometheus.Gauge

	// nextCheck is the unix-nano time from which the next handshake rereads
	// the files.
	nextCheck atomic.Int64
	cert      atomic.Pointer[tls.Certificate]
	// client is what GetConfigForClient returns: base cloned with the current
	// pool. Nil until first needed after a pool change.
	client atomic.Pointer[tls.Config]

	// mu serializes checks and guards the fields below.
	mu             sync.Mutex
	base           *tls.Config
	pool           *x509.CertPool
	certSum, caSum [sha256.Size]byte
	certErrLogged  time.Time
	caErrLogged    time.Time
}

// newCertReloader loads the certificate, key and client CAs, failing on any
// error: only a reload tolerates a bad file.
func newCertReloader(certFile, keyFile string, caFiles []string, now func() time.Time, log zerolog.Logger, notAfter prometheus.Gauge) (*certReloader, error) {
	if now == nil {
		now = time.Now
	}
	r := &certReloader{certFile: certFile, keyFile: keyFile, caFiles: caFiles, now: now, log: log, notAfter: notAfter}

	sum, cert, err := r.loadCert()
	if err != nil {
		return nil, err
	}
	r.storeCert(sum, cert)

	sum, pool, err := r.loadCAs()
	if err != nil {
		return nil, err
	}
	r.caSum, r.pool = sum, pool

	r.nextCheck.Store(now().Add(certReloadInterval).UnixNano())
	return r, nil
}

// install points base at the reloader: GetCertificate serves the current
// certificate and GetConfigForClient a clone of base with the current client
// CA pool. base must not set Certificates or GetConfigForClient itself, and
// must not change once the server is serving.
func (r *certReloader) install(base *tls.Config) {
	r.mu.Lock()
	defer r.mu.Unlock()
	base.GetCertificate = r.getCertificate
	base.GetConfigForClient = r.getConfigForClient
	base.ClientCAs = r.pool
	r.base = base
}

func (r *certReloader) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.maybeReload()
	return r.cert.Load(), nil
}

// getConfigForClient returns base cloned with the current client CA pool;
// every other setting of base carries over. The clone is built once per pool,
// on first use, so changes made to base before serving are kept.
func (r *certReloader) getConfigForClient(*tls.ClientHelloInfo) (*tls.Config, error) {
	r.maybeReload()
	if c := r.client.Load(); c != nil {
		return c, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := r.client.Load(); c != nil {
		return c, nil
	}
	c := r.base.Clone()
	c.ClientCAs = r.pool
	// The TLS stack never consults the returned config's own hook.
	c.GetConfigForClient = nil
	r.client.Store(c)
	return c, nil
}

// maybeReload rereads the files when certReloadInterval has passed since the
// last check. A handshake that finds another one checking goes on with the
// current material rather than wait for the file reads.
func (r *certReloader) maybeReload() {
	now := r.now()
	if now.UnixNano() < r.nextCheck.Load() {
		return
	}
	if !r.mu.TryLock() {
		return
	}
	defer r.mu.Unlock()
	if now.UnixNano() < r.nextCheck.Load() {
		return
	}
	r.nextCheck.Store(now.Add(certReloadInterval).UnixNano())

	if sum, cert, err := r.loadCert(); err != nil {
		r.logFailure(&r.certErrLogged, now, "server certificate", err)
	} else if sum != r.certSum {
		r.storeCert(sum, cert)
		r.certErrLogged = time.Time{}
		r.log.Info().Str("cert_file", r.certFile).Time("not_after", cert.Leaf.NotAfter).Msg("reloaded the TLS server certificate")
	} else {
		r.certErrLogged = time.Time{}
	}

	if sum, pool, err := r.loadCAs(); err != nil {
		r.logFailure(&r.caErrLogged, now, "client CAs", err)
	} else if sum != r.caSum {
		r.caSum, r.pool = sum, pool
		r.client.Store(nil)
		r.caErrLogged = time.Time{}
		r.log.Info().Strs("ca_files", r.caFiles).Msg("reloaded the TLS client CAs")
	} else {
		r.caErrLogged = time.Time{}
	}
}

// logFailure logs a failed reload unless one of the same kind was logged
// less than errLogInterval ago.
func (r *certReloader) logFailure(last *time.Time, now time.Time, kind string, err error) {
	if !last.IsZero() && now.Sub(*last) < errLogInterval {
		return
	}
	*last = now
	r.log.Error().Err(err).Str("kind", kind).Msg("TLS reload failed; still serving the last good material")
}

func (r *certReloader) storeCert(sum [sha256.Size]byte, cert *tls.Certificate) {
	r.certSum = sum
	r.cert.Store(cert)
	r.notAfter.Set(float64(cert.Leaf.NotAfter.Unix()))
}

// loadCert reads and parses the key pair. tls.X509KeyPair refuses a key that
// does not match the certificate, so a pair caught mid-rotation fails here.
func (r *certReloader) loadCert() ([sha256.Size]byte, *tls.Certificate, error) {
	certPEM, err := os.ReadFile(r.certFile)
	if err != nil {
		return [sha256.Size]byte{}, nil, fmt.Errorf("reading server certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(r.keyFile)
	if err != nil {
		return [sha256.Size]byte{}, nil, fmt.Errorf("reading server key: %w", err)
	}
	sum := digest([][]byte{certPEM, keyPEM})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return sum, nil, fmt.Errorf("loading server key pair: %w", err)
	}
	if cert.Leaf == nil {
		if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return sum, nil, fmt.Errorf("parsing server certificate: %w", err)
		}
	}
	return sum, &cert, nil
}

func (r *certReloader) loadCAs() ([sha256.Size]byte, *x509.CertPool, error) {
	contents := make([][]byte, len(r.caFiles))
	for i, f := range r.caFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			return [sha256.Size]byte{}, nil, fmt.Errorf("reading client CA file %s: %w", f, err)
		}
		contents[i] = b
	}
	pool, err := parseClientCAs(r.caFiles, contents)
	return digest(contents), pool, err
}

// digest hashes parts with their lengths, so moving bytes between files
// changes it.
func digest(parts [][]byte) [sha256.Size]byte {
	h := sha256.New()
	var n [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		h.Write(n[:])
		h.Write(p)
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum
}
