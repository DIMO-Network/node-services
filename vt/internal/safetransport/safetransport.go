// Package safetransport provides SSRF-hardened HTTP plumbing for outbound
// calls to developer-supplied webhook URLs.
//
// Any developer with a license can register a webhook target URL, so both the
// registration verification probe and the webhook sender must refuse to reach
// internal addresses: loopback, RFC 1918, carrier-grade NAT, link-local
// (including the cloud metadata endpoint 169.254.169.254), unique-local IPv6,
// and the other special-purpose ranges in internal/publicdial.
//
// The real guard is a net.Dialer Control hook. It runs after DNS resolution,
// on every connection attempt, with the IP actually being dialed. That covers
// DNS rebinding (a hostname that resolves to a public IP at registration and a
// private one at delivery) and redirects (every hop is dialed through the same
// transport). Policy.CheckHost is a registration-time check that gives a clear
// error early; it is not sufficient on its own.
package safetransport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"github.com/DIMO-Network/node-services/internal/publicdial"
)

const (
	dialTimeout = 10 * time.Second
	// maxRedirects caps how many redirects one webhook request may follow.
	maxRedirects = 3
)

var (
	// ErrBlockedAddress is returned when a destination is in a blocked range
	// and not in the configured allowlist.
	ErrBlockedAddress = errors.New("destination address is not allowed")
	// ErrUnresolvable is returned when a hostname has no addresses.
	ErrUnresolvable = errors.New("hostname could not be resolved")
)

// IsBlocked reports whether webhook traffic must not reach addr (unless
// allowlisted): it is not on the public internet (publicdial.Public), or invalid.
func IsBlocked(addr netip.Addr) bool { return !publicdial.Public(addr) }

// Resolver looks up the IP addresses of a host. *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Policy decides which destinations outbound webhook traffic may reach.
// The zero value is not usable; create one with NewPolicy.
type Policy struct {
	allowed  []netip.Prefix
	resolver Resolver
}

// Option configures a Policy.
type Option func(*Policy)

// WithResolver sets the resolver CheckHost uses. Defaults to net.DefaultResolver.
func WithResolver(r Resolver) Option {
	return func(p *Policy) { p.resolver = r }
}

// NewPolicy returns a Policy that blocks what IsBlocked does except
// for the given allowlisted CIDRs (e.g. "10.1.2.0/24"). An empty allowlist,
// the production default, blocks every internal range.
func NewPolicy(allowedCIDRs []string, opts ...Option) (*Policy, error) {
	p := &Policy{resolver: net.DefaultResolver}
	for _, c := range allowedCIDRs {
		if c == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed CIDR %q: %w", c, err)
		}
		p.allowed = append(p.allowed, prefix.Masked())
	}
	for _, o := range opts {
		o(p)
	}
	return p, nil
}

// Strict returns a Policy with an empty allowlist: every blocked range is
// refused.
func Strict() *Policy {
	return &Policy{resolver: net.DefaultResolver}
}

// Permits reports whether webhook traffic may reach addr.
func (p *Policy) Permits(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	for _, a := range p.allowed {
		if a.Contains(addr) {
			return true
		}
	}
	return !IsBlocked(addr)
}

// CheckHost resolves host (a hostname or IP literal) and returns
// ErrBlockedAddress if any of its addresses is not permitted, or
// ErrUnresolvable if it has none. Use it to reject bad URLs at registration;
// enforcement happens at dial time regardless.
func (p *Policy) CheckHost(ctx context.Context, host string) error {
	if addr, err := netip.ParseAddr(host); err == nil {
		if !p.Permits(addr) {
			return fmt.Errorf("%w: %s", ErrBlockedAddress, addr)
		}
		return nil
	}
	addrs, err := p.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrUnresolvable, host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("%w: %s", ErrUnresolvable, host)
	}
	for _, addr := range addrs {
		if !p.Permits(addr) {
			return fmt.Errorf("%w: %s resolves to %s", ErrBlockedAddress, host, addr)
		}
	}
	return nil
}

// control is the net.Dialer Control hook. address is the resolved "ip:port"
// being dialed, so the check sees the real destination.
func (p *Policy) control(_, address string, _ syscall.RawConn) error {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("safetransport: cannot parse dial address %q: %w", address, err)
	}
	if !p.Permits(addrPort.Addr()) {
		return fmt.Errorf("safetransport: refusing to dial %s: %w", addrPort.Addr(), ErrBlockedAddress)
	}
	return nil
}

// Transport returns an *http.Transport whose dialer refuses addresses the
// policy does not permit. It is a clone of http.DefaultTransport (pooling,
// HTTP/2, TLS defaults) with proxying disabled, so HTTP(S)_PROXY settings can
// not route around the dial check.
func (p *Policy) Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = (&net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   p.control,
	}).DialContext
	return t
}

// Client returns an *http.Client using Transport. It follows at most
// maxRedirects redirects, never from https to http; each hop is dialed through
// the same guarded transport.
func (p *Policy) Client(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     p.Transport(),
		CheckRedirect: checkRedirect,
	}
}

// WithoutURL returns the reason of an error of http.Client.Do, without the URL that
// it repeats. The path and query of a webhook's URL are often what lets one call it,
// and errors go to the log.
func WithoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("refusing redirect from https to %s", req.URL.Scheme)
	}
	return nil
}
