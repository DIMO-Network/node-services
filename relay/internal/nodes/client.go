// Package nodes knows the nodes that take data and keeps one delivery running
// for each that a vehicle is routed to.
package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/relay/internal/clean"
)

// Info is a node that may take data, as node-control lists it.
type Info struct {
	ID          string `json:"id"`
	Hostname    string `json:"hostname"`
	ConnectCode string `json:"connectCode"`
}

var (
	idPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	hostPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ValidHostname is whether h is a bare lower-case DNS name of two labels or more.
func ValidHostname(h string) bool { return len(h) <= 253 && hostPattern.MatchString(h) }

// Address is the endpoint a vehicle's DID document publishes to use the node.
func (i Info) Address() string { return "https://" + i.Hostname }

// List keeps node-control's last good answer. When node-control is down nothing
// changes: a node that is gone stops taking data by itself.
type List struct {
	// URL is node-control's GET /internal/relay/nodes.
	URL  string
	HTTP *http.Client
	Now  func() time.Time

	mu   sync.RWMutex
	byID map[string]Info
	// last is every node as it was listed last, and named whom the last answer
	// names at all, also in an entry that makes no sense.
	last  map[string]Info
	named map[string]bool
	at    time.Time
	valid bool
}

// maxList bounds the answer: 50 nodes is the design's ceiling, at under 1 KB each.
const maxList = 1 << 20

// Refresh reads the list again. An entry that makes no sense is left out and
// reported in the error, which then does not keep the rest from being used.
func (l *List) Refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.URL, nil)
	if err != nil {
		return err
	}
	resp, err := l.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("node list: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxList+1))
	if err != nil {
		return fmt.Errorf("node list: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("node list: status %d", resp.StatusCode)
	}
	if len(body) > maxList {
		return errors.New("node list: too large")
	}
	var in []Info
	if err := json.Unmarshal(body, &in); err != nil || in == nil {
		return fmt.Errorf("node list: not a list: %w", err)
	}
	var bad error
	byID, named := make(map[string]Info, len(in)), make(map[string]bool, len(in))
	for _, n := range in {
		named[n.ID] = true
		_, twice := byID[n.ID]
		if twice || !idPattern.MatchString(n.ID) || !ValidHostname(n.Hostname) || n.ConnectCode == "" {
			bad = errors.Join(bad, fmt.Errorf("node list: left out %s", clean.Text(n.ID)))
			continue
		}
		byID[n.ID] = n
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.byID, l.named, l.at, l.valid = byID, named, l.Now(), true
	if l.last == nil {
		l.last = map[string]Info{}
	}
	maps.Copy(l.last, byID)
	return bad
}

// Last is the node with id as it was listed last, also when it isn't any more.
func (l *List) Last(id string) (Info, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	n, ok := l.last[id]
	return n, ok
}

// Named is whether the last answer names a node id, also in an entry that was left
// out.
func (l *List) Named(id string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.named[id]
}

// Get is the node with id.
func (l *List) Get(id string) (Info, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	n, ok := l.byID[id]
	return n, ok
}

// All is every node.
func (l *List) All() []Info {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]Info, 0, len(l.byID))
	for _, n := range l.byID {
		out = append(out, n)
	}
	return out
}

// Loaded is whether a list was ever read.
func (l *List) Loaded() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.valid
}

// Age is how long ago node-control last answered.
func (l *List) Age() (time.Duration, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.Now().Sub(l.at), l.valid
}

// HostOf reads an endpoint a vehicle's document publishes: the hostname, or ""
// unless it is exactly "https://" and one ValidHostname takes.
func HostOf(endpoint string) string {
	h, ok := strings.CutPrefix(endpoint, "https://")
	if !ok || !ValidHostname(h) {
		return ""
	}
	return h
}
