// Package worldtest stands in for the services the relay asks: the DID
// directory, identity-api, the org host and node-control.
package worldtest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
)

// DID is a well-formed did:dimo for a name of letters.
func DID(name string) string { return "did:dimo:" + (name + strings.Repeat("a", 24))[:24] }

// Wallet is the nth test wallet, in lower case.
func Wallet(n int) string { return fmt.Sprintf("0x%040x", n) }

// Service is a published service.
type Service struct {
	Type     string `json:"type"`
	Endpoint string `json:"endpoint"`
}

// Node is an entry of node-control's list.
type Node struct {
	ID          string `json:"id"`
	Hostname    string `json:"hostname"`
	ConnectCode string `json:"connectCode"`
}

// World answers for all of them. Set Down to make one fail.
type World struct {
	Directory, Identity, OrgHost, NodeControl *httptest.Server

	mu      sync.Mutex
	lines   []line
	docs    map[string]*line
	owners  map[uint64]string
	grants  map[string][]map[string]any // vehicle: entries of /me/delegations
	unread  map[string]bool             // vehicles with records that are too much to read
	nodes   []Node
	down    map[string]bool
	onRead  func(did string)
	Asked   []string // the queries identity-api got
	reads   int
	headers http.Header
	asked   url.Values // of the org host's last request
}

type line struct {
	Seq       int64  `json:"seq"`
	DID       string `json:"did"`
	Operation struct {
		Type     string             `json:"type"`
		Services map[string]Service `json:"services"`
	} `json:"operation"`
}

// New starts a World.
func New(t *testing.T) *World {
	t.Helper()
	w := &World{docs: map[string]*line{}, owners: map[uint64]string{}, grants: map[string][]map[string]any{}, unread: map[string]bool{}, down: map[string]bool{}}
	serve := func(name string, h http.HandlerFunc) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			w.mu.Lock()
			down := w.down[name]
			w.mu.Unlock()
			if down {
				http.Error(rw, "down", http.StatusInternalServerError)
				return
			}
			h(rw, r)
		}))
		t.Cleanup(s.Close)
		return s
	}
	w.Directory = serve("directory", w.directory)
	w.Identity = serve("identity", w.identity)
	w.OrgHost = serve("orghost", w.orgHost)
	w.NodeControl = serve("nodecontrol", func(rw http.ResponseWriter, _ *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		_ = json.NewEncoder(rw).Encode(append([]Node{}, w.nodes...))
	})
	return w
}

// Down makes directory, identity, orghost or nodecontrol fail, or work again.
func (w *World) Down(name string, down bool) { w.mu.Lock(); defer w.mu.Unlock(); w.down[name] = down }

// SetNodes is node-control's list.
func (w *World) SetNodes(n ...Node) { w.mu.Lock(); defer w.mu.Unlock(); w.nodes = n }

// SetOwner makes wallet the owner of token; "" burns it.
func (w *World) SetOwner(token uint64, wallet string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.owners[token] = wallet
}

// Publish appends an operation that gives did these services.
func (w *World) Publish(did string, services map[string]Service) {
	w.op(did, "plc_operation", services)
}

// PublishAddress publishes endpoint as did's node; "" takes it away.
func (w *World) PublishAddress(did, endpoint string) {
	if endpoint == "" {
		w.Publish(did, nil)
		return
	}
	w.Publish(did, map[string]Service{"dimo_storage": {"DimoStorageNode", endpoint}})
}

// Transfer hands did to somebody else, which drops every service.
func (w *World) Transfer(did string) { w.op(did, "dimo_transfer", nil) }

// Tombstone deactivates did.
func (w *World) Tombstone(did string) { w.op(did, "plc_tombstone", nil) }

func (w *World) op(did, kind string, services map[string]Service) {
	w.mu.Lock()
	defer w.mu.Unlock()
	l := line{DID: did, Seq: int64(len(w.lines)) + 1}
	l.Operation.Type, l.Operation.Services = kind, services
	w.lines = append(w.lines, l)
	w.docs[did] = &l
}

// Restore drops the directory's operations after seq, as an old backup would.
func (w *World) Restore(seq int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lines = w.lines[:seq]
	w.docs = map[string]*line{}
	for i := range w.lines {
		w.docs[w.lines[i].DID] = &w.lines[i]
	}
}

// OnRead runs f before a document is answered.
func (w *World) OnRead(f func(did string)) { w.mu.Lock(); defer w.mu.Unlock(); w.onRead = f }

func (w *World) directory(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	f := w.onRead
	w.mu.Unlock()
	did := strings.TrimPrefix(r.URL.Path, "/")
	if f != nil && did != "export" {
		f(did)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reads++
	if did == "export" {
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		rw.Header().Set("X-Registry-Seq", strconv.Itoa(len(w.lines)))
		for _, l := range w.lines {
			if l.Seq > after && limit > 0 {
				_ = json.NewEncoder(rw).Encode(l)
				limit--
			}
		}
		return
	}
	l := w.docs[did]
	switch {
	case l == nil:
		http.Error(rw, "not found", http.StatusNotFound)
	case l.Operation.Type == "plc_tombstone":
		http.Error(rw, "gone", http.StatusGone)
	default:
		services := []map[string]string{}
		for id, s := range l.Operation.Services {
			services = append(services, map[string]string{"id": "#" + id, "type": s.Type, "serviceEndpoint": s.Endpoint})
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"id": did, "service": services})
	}
}

var aliased = regexp.MustCompile(`v(\d+): vehicle\(tokenId: (\d+)\)`)

func (w *World) identity(rw http.ResponseWriter, r *http.Request) {
	var req struct{ Query string }
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.Asked = append(w.Asked, req.Query)
	data, errs := map[string]any{}, []any{}
	for _, m := range aliased.FindAllStringSubmatch(req.Query, -1) {
		n, _ := strconv.ParseUint(m[2], 10, 64)
		alias := "v" + m[1]
		if o := w.owners[n]; o != "" {
			data[alias] = map[string]any{"tokenId": n, "owner": o}
			continue
		}
		data[alias] = nil
		errs = append(errs, map[string]any{"message": "No vehicle", "path": []string{alias}, "extensions": map[string]string{"code": "NOT_FOUND"}})
	}
	out := map[string]any{"data": data}
	if len(errs) > 0 {
		out["errors"] = errs
	}
	_ = json.NewEncoder(rw).Encode(out)
}

// Queries is how many requests identity-api got.
func (w *World) Queries() int { w.mu.Lock(); defer w.mu.Unlock(); return len(w.Asked) }

// Grant is an entry of the org host's answer: from's live grant over vehicle.
// Tests change what they need to.
func Grant(from, vehicle string) map[string]any {
	uri := "at://" + from + "/" + delegation.CollectionDelegation + "/g1"
	return map[string]any{
		"uri": uri, "record": map[string]any{"assigner": from, "assignee": "relay"},
		"coverage": map[string]any{"vehicle": vehicle, "live": []string{"telemetry:write"}, "chain": []string{uri}},
	}
}

// Revoked is Grant once from took it back.
func Revoked(from, vehicle string) map[string]any {
	e := Grant(from, vehicle)
	delete(e, "coverage")
	e["tombstone"], e["refused"] = map[string]any{"at": "2026-01-01T00:00:00Z"}, "revoked"
	return e
}

// Expired is Grant once its time is over.
func Expired(from, vehicle string) map[string]any {
	e := Grant(from, vehicle)
	delete(e, "coverage")
	e["refused"] = "not_valid"
	return e
}

// Unread makes the org host fail for vehicle alone, or answer again.
func (w *World) Unread(vehicle string, v bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.unread[vehicle] = v
}

// SetGrants is what the org host tells the relay about vehicle.
func (w *World) SetGrants(vehicle string, entries ...map[string]any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.grants[vehicle] = entries
}

func (w *World) orgHost(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.headers, w.asked = r.Header.Clone(), r.URL.Query()
	v := r.URL.Query().Get("vehicle")
	if w.unread[v] {
		http.Error(rw, `{"code":"too_much"}`, http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(rw).Encode(map[string]any{"at": "2026-01-01T00:00:00Z", "delegations": append([]map[string]any{}, w.grants[v]...), "vehicle": v})
}

// OrgHostAsked is the org host's last query.
func (w *World) OrgHostAsked() url.Values { w.mu.Lock(); defer w.mu.Unlock(); return w.asked }

// OrgHostHeaders are the headers of the org host's last request.
func (w *World) OrgHostHeaders() http.Header { w.mu.Lock(); defer w.mu.Unlock(); return w.headers }
