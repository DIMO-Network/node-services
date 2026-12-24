package nodes

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/relaycert"
	"github.com/DIMO-Network/node-services/internal/publicdial"
	"github.com/DIMO-Network/node-services/relay/internal/clean"
	"github.com/DIMO-Network/node-services/relay/internal/deliver"
)

// Conn is the way to one node: its addresses and roots, the relay's certificate
// and the client for its din. Everything it reads comes from a customer's
// machine, so every address is dialed through HTTP's guard, and it runs on
// goroutines of its own: a node that hangs holds up nobody else.
type Conn struct {
	Host     string
	Identity relaycert.Identity
	// HTTP makes a client that reaches public addresses only.
	HTTP func(timeout time.Duration) *http.Client
	Log  *slog.Logger
	// Recheck is how often the node's directory is read again, for a new root
	// or address.
	Recheck time.Duration
	Backoff func(attempt int) time.Duration

	// Suspect is the least time between two reads of the directory that follow
	// from din being out of reach, as when its root certificate changed.
	Suspect time.Duration
	// Ping is after how long without a word din is asked whether it is there, and
	// how long it may take to say so.
	Ping time.Duration

	mu    sync.Mutex
	din   *deliver.Din
	renew *relaycert.Renewer
	err   error
}

var errConnecting = errors.New("connecting to the node")

// NewConn is a Conn with production's guards and timings.
func NewConn(host string, id relaycert.Identity, log *slog.Logger) *Conn {
	return &Conn{Host: host, Identity: id, HTTP: publicdial.Client, Log: log, Recheck: time.Hour, Suspect: time.Minute, Ping: 15 * time.Second, Backoff: deliver.Backoff}
}

// Din is the node now, or a *deliver.Unavailable saying why not yet.
func (c *Conn) Din() (*deliver.Din, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.din != nil {
		return c.din, nil
	}
	err := c.err
	if err == nil {
		err = errConnecting
	}
	return nil, &deliver.Unavailable{Relay: errors.Is(err, relaycert.ErrNotAccepted), Err: err}
}

// CertificateNotAfter is when the relay's certificate for the node expires.
func (c *Conn) CertificateNotAfter() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.renew == nil {
		return time.Time{}
	}
	return c.renew.NotAfter()
}

// Run connects, renews the certificate and follows the node's directory until
// ctx is done.
func (c *Conn) Run(ctx context.Context) {
	for attempt := 0; ctx.Err() == nil; attempt++ {
		if c.connected(ctx) {
			attempt = 0
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(c.Backoff(attempt)):
		}
	}
}

// connected connects once and serves until the node's addresses or roots
// change. It is false when connecting failed.
func (c *Conn) connected(ctx context.Context) bool {
	n, r, err := c.connect(ctx)
	if err != nil {
		if ctx.Err() == nil {
			c.Log.Warn("connecting to the node failed", "host", c.Host, "err", clean.Error(err))
		}
		c.set(nil, nil, clean.Error(err))
		return false
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	renewing := make(chan struct{})
	go func() { defer close(renewing); _ = r.Run(ctx) }()
	defer func() { cancel(); <-renewing }()

	hc := c.HTTP(30 * time.Second)
	tr := hc.Transport.(*http.Transport)
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: n.DinRoots, GetClientCertificate: r.GetClientCertificate}
	tr.MaxConnsPerHost = 4
	// All posts share one HTTP/2 connection. Without a ping they would all go into one
	// whose other end is gone, until the system gives it up after 15 minutes or more.
	tr.HTTP2 = &http.HTTP2Config{SendPingTimeout: c.Ping, PingTimeout: c.Ping}
	defer tr.CloseIdleConnections()
	unreachable := make(chan struct{}, 1)
	c.set(&deliver.Din{URL: n.Din + "/", Client: hc, Unreachable: func() {
		select {
		case unreachable <- struct{}{}:
		default:
		}
	}}, r, nil)
	for {
		read := time.Now()
		select {
		case <-ctx.Done():
			return true
		case <-time.After(c.Recheck):
		case <-unreachable:
			select {
			case <-ctx.Done():
				return true
			case <-time.After(min(c.Suspect, c.Recheck) - time.Since(read)):
			}
		}
		now, err := c.discover(ctx)
		if err == nil && (now.Din != n.Din || now.Dauth != n.Dauth || now.CAE != n.CAE || now.DinRootPEM != n.DinRootPEM || !now.CAERoots.Equal(n.CAERoots)) {
			c.Log.Info("the node's addresses or roots changed; connecting again", "host", c.Host)
			return true
		}
	}
}

func (c *Conn) discover(ctx context.Context) (relaycert.Node, error) {
	hc := c.HTTP(20 * time.Second)
	defer hc.CloseIdleConnections()
	return relaycert.Discover(ctx, hc, c.Host)
}

func (c *Conn) connect(ctx context.Context) (relaycert.Node, *relaycert.Renewer, error) {
	n, err := c.discover(ctx)
	if err != nil {
		return n, nil, err
	}
	log := c.Log.With("host", c.Host)
	r := &relaycert.Renewer{Log: log, Enrol: func(ctx context.Context) (*tls.Certificate, error) {
		hc := c.HTTP(30 * time.Second)
		defer hc.CloseIdleConnections()
		cert, err := relaycert.Enrol(ctx, hc, c.Identity, n)
		return cert, clean.Error(err)
	}}
	startCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return n, r, r.Start(startCtx)
}

func (c *Conn) set(d *deliver.Din, r *relaycert.Renewer, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.din, c.err = d, err
	if r != nil {
		c.renew = r
	}
}
