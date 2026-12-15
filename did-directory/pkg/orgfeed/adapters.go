package orgfeed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/proof"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
)

// Defaults for DirectoryKeys.
const (
	DefaultKeysTTL    = 5 * time.Minute
	DefaultMinRefresh = 10 * time.Second
)

// DirectoryKeys answers orgs' #dimo_org keys from the directory's audit log
// (proof.OrgKeys), cached for TTL. A refresh is honoured at most once per
// MinRefresh per org, and a failure (an org with no key, the directory
// unreachable) is remembered for MinRefresh: whoever may publish on the stream
// can send commits that fail to verify, under orgs that do not exist, and
// each would otherwise cost the registry a request.
type DirectoryKeys struct {
	// Dir is the directory: pkg/client.Client.
	Dir proof.AuditLog
	// TTL and MinRefresh default to DefaultKeysTTL and DefaultMinRefresh.
	TTL        time.Duration
	MinRefresh time.Duration

	now       func() time.Time
	mu        sync.Mutex
	cache     map[string]cachedKeys
	nextSweep int
}

type cachedKeys struct {
	keys    repo.KeySchedule
	err     error
	fetched time.Time
}

// Keys implements Keys.
func (d *DirectoryKeys) Keys(ctx context.Context, org string, refresh bool) (repo.KeySchedule, error) {
	ttl, minRefresh := d.TTL, d.MinRefresh
	if ttl <= 0 {
		ttl = DefaultKeysTTL
	}
	if minRefresh <= 0 {
		minRefresh = DefaultMinRefresh
	}
	now := time.Now()
	if d.now != nil {
		now = d.now()
	}
	d.mu.Lock()
	c, ok := d.cache[org]
	d.mu.Unlock()
	if ok {
		age := now.Sub(c.fetched)
		// A failure is kept for MinRefresh only, whatever the caller asks.
		if c.err != nil && age < minRefresh {
			return nil, c.err
		}
		if c.err == nil && age < ttl && (!refresh || age < minRefresh) {
			return c.keys, nil
		}
	}
	keys, err := proof.OrgKeys(ctx, d.Dir, org)
	if ctx.Err() != nil {
		return nil, err
	}
	d.mu.Lock()
	if d.cache == nil {
		d.cache = map[string]cachedKeys{}
	}
	d.cache[org] = cachedKeys{keys: keys, err: err, fetched: now}
	if len(d.cache) >= d.nextSweep {
		// Drop what has outlived its use, so orgs named by junk do not grow
		// the cache without bound. Sweeping again only once it has doubled
		// keeps the cost per lookup constant.
		for o, c := range d.cache {
			age := now.Sub(c.fetched)
			if (c.err != nil && age >= minRefresh) || age >= ttl {
				delete(d.cache, o)
			}
		}
		d.nextSweep = max(2*len(d.cache), 1024)
	}
	d.mu.Unlock()
	return keys, err
}

// DocumentResolver resolves DID documents: pkg/client.Client.
type DocumentResolver interface {
	Resolve(ctx context.Context, did string) (*did.DIDDocument, error)
}

// OrgHostServiceID is the service entry by which an org's DID names its host.
const OrgHostServiceID = "dimo_org_host"

// HostSource reads an org's log from the host its DID names as
// #dimo_org_host, GET /orgs/:org/commits, with an identity token bound to Key.
// The host must let the token's DID read any org's log: its FEED_READER_DIDS.
// A self-hosted host is reached the same way; what it serves is verified like
// everything else the follower takes.
//
// Whoever controls an org DID chooses that URL, so unless AllowPrivate is set
// HostSource calls only https endpoints on public addresses. The address is
// checked when the connection is dialled, after DNS, so a name cannot rebind
// to an internal address past the check; no proxy is used and no redirect is
// followed. A refusal's body reaches the error only as a short printable
// snippet.
type HostSource struct {
	Documents DocumentResolver
	// Token supplies the identity token, Key the DPoP key it is bound to.
	Token func(ctx context.Context) (string, error)
	Key   *dpop.Key
	// AllowPrivate permits http endpoints and loopback, private, link-local
	// and shared addresses: for tests, and an install that reaches its own
	// host on a private network.
	AllowPrivate bool
	// HTTP replaces the client HostSource builds, and with it the address
	// checks: a caller that sets it makes its own.
	HTTP *http.Client

	once   sync.Once
	client *http.Client
}

// nonPublic are the ranges, beyond what net.IP classifies, that are not the
// public internet: shared address space (carrier NAT, many clusters),
// "this network", IETF protocol assignments, benchmarking and documentation.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func publicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func (h *HostSource) httpClient() *http.Client {
	if h.HTTP != nil {
		return h.HTTP
	}
	h.once.Do(func() {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		if !h.AllowPrivate {
			dialer.Control = func(_, address string, _ syscall.RawConn) error {
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					return err
				}
				addr, err := netip.ParseAddr(host)
				if err != nil || !publicAddr(addr) {
					return fmt.Errorf("%s is not a public address", host)
				}
				return nil
			}
		}
		h.client = &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{DialContext: dialer.DialContext, Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, MaxIdleConnsPerHost: 4},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
	return h.client
}

// Commits implements Source.
func (h *HostSource) Commits(ctx context.Context, org string, after int64) ([]Entry, error) {
	host, err := h.host(ctx, org)
	if err != nil {
		return nil, err
	}
	if h.Token == nil || h.Key == nil {
		return nil, errors.New("orgfeed: HostSource needs Token and Key: org hosts take only DPoP-bound tokens")
	}
	u := host + "/orgs/" + url.PathEscape(org) + "/commits?after=" + strconv.FormatInt(after, 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	token, err := h.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("identity token: %w", err)
	}
	p, err := h.Key.Proof(http.MethodGet, req.URL.String(), token, time.Now())
	if err != nil {
		return nil, fmt.Errorf("DPoP proof: %w", err)
	}
	req.Header.Set("Authorization", dpop.TokenType+" "+token)
	req.Header.Set(dpop.HeaderName, p)
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %d %s", u, resp.StatusCode, snippet(body))
	}
	var out struct {
		Commits []Entry `json:"commits"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("GET %s: %w", u, err)
	}
	return out.Commits, nil
}

func (h *HostSource) host(ctx context.Context, org string) (string, error) {
	doc, err := h.Documents.Resolve(ctx, org)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", org, err)
	}
	for _, s := range doc.Service {
		if s.ID == "#"+OrgHostServiceID || s.ID == org+"#"+OrgHostServiceID {
			return h.endpoint(org, s.ServiceEndpoint)
		}
	}
	return "", fmt.Errorf("%s names no #%s", org, OrgHostServiceID)
}

// endpoint checks the URL an org's DID names as its host: https (or http with
// AllowPrivate), a host, and no userinfo, query or fragment.
func (h *HostSource) endpoint(org, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", fmt.Errorf("%s's #%s is not a plain host URL", org, OrgHostServiceID)
	}
	if u.Scheme != "https" && !(h.AllowPrivate && u.Scheme == "http") {
		return "", fmt.Errorf("%s's #%s must be https", org, OrgHostServiceID)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// snippet is at most 128 bytes of a response body, printable ASCII only.
func snippet(body []byte) string {
	if len(body) > 128 {
		body = body[:128]
	}
	out := make([]byte, 0, len(body))
	for _, b := range body {
		if b >= 0x20 && b < 0x7f {
			out = append(out, b)
		}
	}
	return strings.TrimSpace(string(out))
}
