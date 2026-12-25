// Package relaycert gets a relay its client certificate for a DIMO node and
// keeps it fresh, with nothing but the relay's own DID key. The relay signs in
// at the node's dauth, which proves the DID, and the node's external CA trades
// that token for a certificate naming the DID. No node operator is involved,
// and the relay never sees the node's cloud account.
package relaycert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/signin"
)

// SignPath is the external CA's certificate endpoint. The node's dauth issues
// a token for CAE + SignPath to the relays the node accepts, and to nobody else.
const SignPath = "/1.0/sign"

// notAllowed is dauth's error code for a relay that is not on the node's list.
// A 403 without it is somebody else's, such as a proxy's.
const notAllowed = "relay_not_allowed"

// ErrNotAccepted is a node that does not accept this relay: its owner has to
// add the relay's DID. Trying again does not help.
var ErrNotAccepted = errors.New("the node does not accept this relay")

// Node is where a node's services are and what to trust them by, as its
// service directory publishes them.
type Node struct {
	Din, Dauth, CAE    string
	DinRoots, CAERoots *x509.CertPool
	// DinRootPEM is DinRoots as published, for a relay that needs it in a file.
	DinRootPEM string
}

// Discover reads https://storage-node.<host>/.well-known/index.json. host is
// the node's hostname; every address in the answer must be under it, so a node
// can't send the relay to somebody else's.
func Discover(ctx context.Context, hc *http.Client, host string) (Node, error) {
	host = strings.ToLower(host)
	if u, err := url.Parse("https://" + host); err != nil || host == "" || u.Hostname() != host || *u != (url.URL{Scheme: "https", Host: host}) {
		return Node{}, fmt.Errorf("%q is not a hostname", host)
	}
	return discover(ctx, hc, "https://storage-node."+host+"/.well-known/index.json", host)
}

func discover(ctx context.Context, hc *http.Client, indexURL, host string) (Node, error) {
	var idx struct {
		Services []struct{ Name, URL, RootCertificate string }
	}
	if err := call(ctx, hc, http.MethodGet, indexURL, nil, &idx); err != nil {
		return Node{}, fmt.Errorf("service directory: %w", err)
	}
	var n Node
	for _, s := range idx.Services {
		u, err := url.Parse(s.URL)
		if err != nil || u.Scheme != "https" || !strings.HasSuffix(u.Hostname(), "."+host) {
			return Node{}, fmt.Errorf("service directory: %s is not an https address under %s", s.Name, host)
		}
		switch s.Name {
		case "Din":
			n.Din, n.DinRoots, n.DinRootPEM = strings.TrimRight(s.URL, "/"), pool(s.RootCertificate), s.RootCertificate
		case "CAE":
			n.CAE, n.CAERoots = strings.TrimRight(s.URL, "/"), pool(s.RootCertificate)
		case "Auth":
			n.Dauth = strings.TrimSuffix(strings.TrimRight(s.URL, "/"), "/signin")
		}
	}
	if n.Din == "" || n.Dauth == "" || n.CAE == "" || n.DinRoots == nil || n.CAERoots == nil {
		return Node{}, errors.New("service directory: din, dauth or the external CA, or a root certificate, is missing")
	}
	return n, nil
}

func pool(p string) *x509.CertPool {
	c := x509.NewCertPool()
	if !c.AppendCertsFromPEM([]byte(p)) {
		return nil
	}
	return c
}

// Identity is the relay's DID and how it signs in as it.
type Identity struct {
	DID string
	// Key is the P-256 key of the DID's #signing method.
	Key *ecdsa.PrivateKey
}

// Enrol gets a new certificate, with a new key, from the node. It is
// ErrNotAccepted when the node's list does not hold the DID. hc calls dauth;
// the external CA, whose root is not a public one, is called with a client of
// its own that dials as hc does.
func Enrol(ctx context.Context, hc *http.Client, id Identity, n Node) (*tls.Certificate, error) {
	tok, err := signin.SignIn(ctx, signin.Request{
		Dauth: n.Dauth, DID: id.DID, Key: id.Key, Audience: []string{n.CAE + SignPath}, Scope: "read", HTTP: hc,
	})
	var he *signin.HTTPError
	if errors.As(err, &he) && he.Status == http.StatusForbidden && strings.Contains(he.Body, notAllowed) {
		return nil, fmt.Errorf("%w: %s", ErrNotAccepted, he.Body)
	}
	if err != nil {
		return nil, fmt.Errorf("sign in: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	did, err := url.Parse(id.DID)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: id.DID}, URIs: []*url.URL{did},
	}, key)
	if err != nil {
		return nil, err
	}
	ca := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: n.CAERoots}}}
	ca.CheckRedirect = hc.CheckRedirect
	if hc.Transport != nil {
		t, ok := hc.Transport.(*http.Transport)
		if !ok {
			// Its dialer, which may refuse private addresses, is out of reach.
			return nil, fmt.Errorf("the client's transport is a %T: Enrol needs an *http.Transport, to dial the external CA as it does", hc.Transport)
		}
		if t.DialContext != nil {
			ca.Transport.(*http.Transport).DialContext = t.DialContext
		}
	}
	defer ca.CloseIdleConnections()
	var out struct {
		CertChain []string `json:"certChain"`
	}
	err = call(ctx, ca, http.MethodPost, n.CAE+SignPath, map[string]string{
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), "ott": tok.Token,
	}, &out)
	if err != nil {
		return nil, fmt.Errorf("external CA: %w", err)
	}
	cert := &tls.Certificate{PrivateKey: key}
	for _, c := range out.CertChain {
		if b, _ := pem.Decode([]byte(c)); b != nil {
			cert.Certificate = append(cert.Certificate, b.Bytes)
		}
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("external CA answered without a certificate")
	}
	if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
		return nil, err
	}
	if len(cert.Leaf.URIs) != 1 || cert.Leaf.URIs[0].String() != id.DID || !key.PublicKey.Equal(cert.Leaf.PublicKey) {
		return nil, errors.New("external CA answered with a certificate for another relay or key")
	}
	return cert, nil
}

// Renewer keeps one node's certificate fresh. Enrolling again is the renewal:
// step-ca's own renewal stays off, because it never asks whether the DID is
// still live or still accepted.
type Renewer struct {
	Enrol func(ctx context.Context) (*tls.Certificate, error)
	// Log hears of failed renewals; nil is slog.Default().
	Log *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	cur atomic.Pointer[tls.Certificate]
}

// Start gets the first certificate.
func (r *Renewer) Start(ctx context.Context) error {
	c, err := r.Enrol(ctx)
	if err != nil {
		return err
	}
	r.cur.Store(c)
	return nil
}

// enrolTimeout bounds one renewal, so a node that never answers costs one try.
const enrolTimeout = 2 * time.Minute

// Run renews once a third of the lifetime is gone, and tries hourly until it
// works. A failed renewal keeps the current certificate. Call Start first. Run
// returns when ctx is done.
func (r *Renewer) Run(ctx context.Context) error {
	now := r.Now
	if now == nil {
		now = time.Now
	}
	log := r.Log
	if log == nil {
		log = slog.Default()
	}
	for {
		cur := r.cur.Load()
		if cur == nil {
			return errNotStarted
		}
		leaf := cur.Leaf
		wait := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 3).Sub(now())
		if wait <= 0 {
			wait = time.Hour // the renewal due at a third failed
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait + mrand.N(10*time.Minute)):
		}
		c, err := r.enrol(ctx)
		if err != nil {
			log.Error("certificate renewal failed; keeping the current one", "err", err, "not_after", leaf.NotAfter)
			continue
		}
		r.cur.Store(c)
	}
}

func (r *Renewer) enrol(ctx context.Context) (*tls.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, enrolTimeout)
	defer cancel()
	return r.Enrol(ctx)
}

var errNotStarted = errors.New("relaycert: no certificate yet: call Start first")

// NotAfter is when the current certificate expires, zero before Start.
func (r *Renewer) NotAfter() time.Time {
	c := r.cur.Load()
	if c == nil {
		return time.Time{}
	}
	return c.Leaf.NotAfter
}

// GetClientCertificate is tls.Config's callback.
func (r *Renewer) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	c := r.cur.Load()
	if c == nil {
		return nil, errNotStarted
	}
	return c, nil
}

func call(ctx context.Context, hc *http.Client, method, u string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b[:min(len(b), 300)])))
	}
	return json.Unmarshal(b, out)
}
