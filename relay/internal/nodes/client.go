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
	// Kept, if set, keeps the list for a pod that starts while node-control is down.
	Kept Kept

	mu   sync.RWMutex
	byID map[string]Info
	// last is every node as it was listed last, and named whom the last answer
	// names at all, also in an entry that makes no sense.
	last  map[string]Info
	named map[string]bool
	at    time.Time // of node-control's answer, to whichever pod
	// valid is whether there is a list to go by, and answered whether node-control
	// gave it to this pod, rather than Kept.
	valid, answered bool
}

// Kept is a place that outlives the pods. *links.Store implements it.
type Kept interface {
	// KeepNodes keeps a list that is age old, unless a newer one is there.
	KeepNodes(ctx context.Context, list []byte, age time.Duration) error
	// KeptNodes is that list and its age; it is nil if there is none.
	KeptNodes(ctx context.Context) (list []byte, age time.Duration, err error)
}

const (
	// MaxKept is how old a kept list may be: as long as Kafka keeps the data, so a
	// longer outage loses no more than it did.
	MaxKept     = 72 * time.Hour
	keptTimeout = 5 * time.Second
)

// keptInfo is what is kept of a node. No connect code: with one a vehicle is
// connected, which has to wait for node-control anyway.
type keptInfo struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
}

// maxList bounds the answer: 50 nodes is the design's ceiling, at under 1 KB each.
const maxList = 1 << 20

// Refresh reads the list again. An entry that makes no sense is left out and
// reported in the error, which then does not keep the rest from being used.
//
// Until node-control has answered this pod, the pod goes by what is kept, and
// reads that again each time too: another pod may have a newer answer, and an
// operator may have deleted it.
func (l *List) Refresh(ctx context.Context) error {
	answered, err := l.ask(ctx)
	if l.Kept == nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, keptTimeout)
	defer cancel()
	switch {
	case answered:
		err = errors.Join(err, l.keep(ctx))
	case !l.Answered():
		err = errors.Join(err, l.recall(ctx))
	}
	return err
}

func (l *List) keep(ctx context.Context) error {
	l.mu.RLock()
	list, age := make([]keptInfo, 0, len(l.byID)), l.Now().Sub(l.at)
	for _, n := range l.byID {
		list = append(list, keptInfo{n.ID, n.Hostname})
	}
	l.mu.RUnlock()
	b, err := json.Marshal(list)
	if err == nil {
		err = l.Kept.KeepNodes(ctx, b, age)
	}
	if err != nil {
		return fmt.Errorf("keeping the node list: %w", err)
	}
	return nil
}

func (l *List) recall(ctx context.Context) error {
	b, age, err := l.Kept.KeptNodes(ctx)
	if err != nil { // what the pod has is as good as before
		return fmt.Errorf("reading the kept node list: %w", err)
	}
	byID, named, at, valid := map[string]Info{}, map[string]bool{}, time.Time{}, false
	switch {
	case b == nil:
		err = errors.New("no node list is kept")
	case age > MaxKept:
		at, err = l.Now().Add(-age), fmt.Errorf("the kept node list is too old: %s", age.Round(time.Second))
	default:
		var in []keptInfo
		if json.Unmarshal(b, &in) != nil || in == nil {
			err = errors.New("the kept node list is not a list")
			break
		}
		for _, n := range in {
			if idPattern.MatchString(n.ID) && ValidHostname(n.Hostname) {
				byID[n.ID], named[n.ID] = Info{ID: n.ID, Hostname: n.Hostname}, true
			}
		}
		at, valid, err = l.Now().Add(-age), true, fmt.Errorf("going by the kept node list, which is %s old", age.Round(time.Second))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.byID, l.named, l.at, l.valid = byID, named, at, valid
	l.remember(byID)
	return err
}

// remember adds to last; l.mu is held.
func (l *List) remember(byID map[string]Info) {
	if l.last == nil {
		l.last = map[string]Info{}
	}
	maps.Copy(l.last, byID)
}

// ask asks node-control. answered is whether its list is used from now on, also
// when err names entries of it that are not.
func (l *List) ask(ctx context.Context) (answered bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.URL, nil)
	if err != nil {
		return false, err
	}
	resp, err := l.HTTP.Do(req)
	if err != nil {
		return false, fmt.Errorf("node list: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxList+1))
	if err != nil {
		return false, fmt.Errorf("node list: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("node list: status %d", resp.StatusCode)
	}
	if len(body) > maxList {
		return false, errors.New("node list: too large")
	}
	var in []Info
	if err := json.Unmarshal(body, &in); err != nil || in == nil {
		return false, fmt.Errorf("node list: not a list: %w", err)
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
	l.byID, l.named, l.at, l.valid, l.answered = byID, named, l.Now(), true, true
	l.remember(byID)
	return true, bad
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

// Loaded is whether there is a list to send by: node-control's own answer, or a
// kept one that isn't too old.
func (l *List) Loaded() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.valid
}

// Answered is whether node-control ever answered this pod. Only then are there
// connect codes.
func (l *List) Answered() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.answered
}

// Age is how long ago node-control last answered: this pod, or the one that kept
// the list. It is known of a list that is too old to go by as well.
func (l *List) Age() (time.Duration, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.Now().Sub(l.at), !l.at.IsZero()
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
