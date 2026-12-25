// Package api is where a vehicle's controller connects it to a node, and
// disconnects it.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/DIMO-Network/node-services/did-directory/pkg/identity"
	"github.com/DIMO-Network/node-services/internal/httpmw"

	"github.com/DIMO-Network/node-services/relay/internal/clean"
	"github.com/DIMO-Network/node-services/relay/internal/links"
	"github.com/DIMO-Network/node-services/relay/internal/nodes"
)

// Server is the relay's public API.
type Server struct {
	Auth     *Auth
	RelayDID string
	Nodes    *nodes.List
	Store    *links.Store
	// Reload makes this pod go by a write at once.
	Reload func(ctx context.Context) error
	// Owner is who owns the vehicle now, "" for nobody (checks.Identity.OwnerNow).
	Owner func(ctx context.Context, token uint64) (string, error)
	// Given is whether controller controls vehicle and granted it to this relay
	// (checks.Grants.Given).
	Given func(ctx context.Context, controller, vehicle string) (bool, error)
	// Address is what vehicle's document publishes now (links.Directory.Address).
	Address func(ctx context.Context, vehicle string) (string, error)
	// Origins may call from a browser.
	Origins []string
	// WritesPerMinute bounds one caller's; 0 is 60. Each pod counts its own.
	WritesPerMinute int
	Log             *slog.Logger

	writes limiter
}

// CodeHeader carries a node's connect code where a request has no body. It is a
// secret, and an address isn't: every proxy on the way may log one.
const CodeHeader = "X-Dimo-Connect-Code"

const (
	maxBody = 4 << 10
	// answerTime bounds one request, with every check it needs.
	answerTime = 50 * time.Second
)

// Handler serves the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/nodes/{id}", s.getNode)
	mux.HandleFunc("GET /v1/vehicles", s.listVehicles)
	mux.HandleFunc("PUT /v1/vehicles/{token}", s.putVehicle)
	mux.HandleFunc("DELETE /v1/vehicles/{token}", s.deleteVehicle)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Add("Vary", "Origin")
		if o := r.Header.Get("Origin"); o != "" && slices.Contains(s.Origins, o) {
			h.Set("Access-Control-Allow-Origin", o)
			if r.Method == http.MethodOptions {
				h.Set("Access-Control-Allow-Methods", "GET, PUT, DELETE")
				h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, DPoP, "+SessionHeader+", "+CodeHeader)
				h.Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		// The rule of every service here (httpmw.EncodedBody). No client of this
		// API has reason to compress a body, and nothing here would decode it.
		if compressed(r) {
			fail(w, http.StatusUnsupportedMediaType, "encoded-body", "send the body uncompressed: Content-Encoding is not accepted")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		ctx, cancel := context.WithTimeout(r.Context(), answerTime)
		defer cancel()
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}

func compressed(r *http.Request) bool {
	var encodings [][]byte
	for _, v := range r.Header.Values("Content-Encoding") {
		encodings = append(encodings, []byte(v))
	}
	return httpmw.EncodedBody(encodings)
}

type nodeAnswer struct {
	NodeID   string `json:"nodeId"`
	Hostname string `json:"hostname"`
	RelayDID string `json:"relayDid"`
	// Address is the endpoint a vehicle's DID document publishes to use the node.
	Address string `json:"address"`
}

type vehicleAnswer struct {
	TokenID     uint64     `json:"tokenId"`
	VehicleDID  string     `json:"vehicleDid"`
	NodeID      string     `json:"nodeId"`
	Hostname    string     `json:"hostname"`
	RelayDID    string     `json:"relayDid"` // whom the grant is for
	State       string     `json:"state"`
	Reason      string     `json:"reason,omitempty"`
	ConnectedAt time.Time  `json:"connectedAt"`
	LastSentAt  *time.Time `json:"lastSentAt,omitempty"`
	// Address is the exact endpoint to publish; PUT only.
	Address string `json:"address,omitempty"`
}

func (s *Server) vehicle(l links.Link) vehicleAnswer {
	n, known := s.Nodes.Get(l.NodeID)
	state, reason := links.Shown(l, n, known)
	return vehicleAnswer{TokenID: l.TokenID, VehicleDID: l.VehicleDID, NodeID: l.NodeID, Hostname: n.Hostname, RelayDID: s.RelayDID, State: state, Reason: reason,
		ConnectedAt: l.CreatedAt, LastSentAt: l.LastSentAt}
}

// node is the node with id when code is its connect code now.
func (s *Server) node(id, code string) (nodes.Info, bool) {
	n, ok := s.Nodes.Get(id)
	// Hashed, so that the time taken says nothing about the code or its length.
	got, want := sha256.Sum256([]byte(code)), sha256.Sum256([]byte(n.ConnectCode))
	same := subtle.ConstantTimeCompare(got[:], want[:]) == 1
	if !ok || !same || n.ConnectCode == "" {
		return nodes.Info{}, false
	}
	return n, true
}

func (s *Server) getNode(w http.ResponseWriter, r *http.Request) {
	if !s.Nodes.Answered() {
		s.unavailable(w, r, "the node list was never read", nil)
		return
	}
	if r.URL.Query().Has("code") {
		fail(w, http.StatusBadRequest, "code-in-address", "send the connect code in the header "+CodeHeader+", never in the address: addresses are logged on the way")
		return
	}
	n, ok := s.node(r.PathValue("id"), r.Header.Get(CodeHeader))
	if !ok {
		fail(w, http.StatusNotFound, "unknown-node", "no such node, or this link is no longer valid")
		return
	}
	answer(w, http.StatusOK, nodeAnswer{NodeID: n.ID, Hostname: n.Hostname, RelayDID: s.RelayDID, Address: n.Address()})
}

func (s *Server) listVehicles(w http.ResponseWriter, r *http.Request) {
	c, ok := s.caller(w, r, identity.ScopeRead)
	if !ok {
		return
	}
	if !s.Nodes.Answered() { // every node would look gone
		s.unavailable(w, r, "the node list was never read", nil)
		return
	}
	list, err := s.Store.Of(r.Context(), c.DID, c.Wallet)
	if err != nil {
		s.unavailable(w, r, "read the links", err)
		return
	}
	out := make([]vehicleAnswer, 0, len(list))
	for _, l := range list {
		out = append(out, s.vehicle(l))
	}
	answer(w, http.StatusOK, out)
}

type putVehicle struct {
	NodeID     string `json:"nodeId"`
	Code       string `json:"code"`
	VehicleDID string `json:"vehicleDid"`
}

// putVehicle connects a vehicle. It takes both credentials, because nothing else
// ties a vehicle's token to its DID: the wallet has to own the one and the DID to
// control the other, now, in one request.
func (s *Server) putVehicle(w http.ResponseWriter, r *http.Request) {
	token, ok := tokenID(w, r)
	if !ok {
		return
	}
	c, ok := s.caller(w, r, identity.ScopeWrite)
	if !ok || !s.allow(w, c) {
		return
	}
	if c.DID == "" || c.Wallet == "" {
		fail(w, http.StatusUnauthorized, "unauthorized", "connecting needs an identity token and a DIMO session")
		return
	}
	if !c.connects(time.Now()) {
		fail(w, http.StatusUnauthorized, "sign-in-again", "connecting needs a DIMO session of the last hour, asked for with the identity token's DID as its nonce")
		return
	}
	var in putVehicle
	if !read(w, r, &in) {
		return
	}
	if !links.ValidDID(in.VehicleDID) {
		fail(w, http.StatusBadRequest, "bad-request", "vehicleDid is not a did:dimo")
		return
	}
	ctx := r.Context()
	if !s.Nodes.Answered() {
		s.unavailable(w, r, "the node list was never read", nil)
		return
	}
	node, ok := s.node(in.NodeID, in.Code)
	if !ok {
		fail(w, http.StatusNotFound, "unknown-node", "no such node, or this link is no longer valid")
		return
	}
	owner, err := s.Owner(ctx, token)
	if err != nil {
		s.unavailable(w, r, "read the owner", err)
		return
	}
	if owner == "" || owner != c.Wallet {
		fail(w, http.StatusForbidden, "not-owner", "the vehicle belongs to another wallet")
		return
	}
	given, err := s.Given(ctx, c.DID, in.VehicleDID)
	if err != nil {
		s.unavailable(w, r, "read the grant", err)
		return
	}
	if !given {
		fail(w, http.StatusConflict, "no-grant", "first grant "+s.RelayDID+" telemetry:write over the vehicle, as its controller; then call again")
		return
	}
	address, err := s.Address(ctx, in.VehicleDID)
	if err != nil {
		s.unavailable(w, r, "read the vehicle's document", err)
		return
	}
	l, known, err := s.Store.Connect(ctx, links.Link{TokenID: token, VehicleDID: in.VehicleDID, NodeID: node.ID, Address: address, Controller: c.DID, Owner: c.Wallet})
	switch {
	case errors.Is(err, links.ErrDIDTaken):
		fail(w, http.StatusConflict, "did-taken", "the vehicle DID is connected under another token")
		return
	case errors.Is(err, links.ErrNodeFull), errors.Is(err, links.ErrRelayFull):
		fail(w, http.StatusConflict, "node-full", err.Error())
		return
	case err != nil:
		s.unavailable(w, r, "write the link", err)
		return
	}
	// The feed passed over a vehicle that had no row until the line above, so the
	// address may have changed since it was read. From here on the feed tells.
	if known {
		s.connected(w, r, l, node)
		return
	}
	if address, err = s.Address(ctx, in.VehicleDID); err != nil {
		// Not known means not published: nothing goes out on a guess.
		if err2 := s.Store.SetAddress(context.WithoutCancel(ctx), l, ""); err2 != nil {
			err = errors.Join(err, err2)
		}
		s.unavailable(w, r, "read the vehicle's document again", err)
		return
	}
	if address != l.Address {
		if err := s.Store.SetAddress(ctx, l, address); err != nil {
			s.unavailable(w, r, "write the address", err)
			return
		}
		l.Address = address
	}
	s.connected(w, r, l, node)
}

func (s *Server) connected(w http.ResponseWriter, r *http.Request, l links.Link, node nodes.Info) {
	s.reload(r)
	out := s.vehicle(l)
	out.Address = node.Address()
	answer(w, http.StatusOK, out)
}

// deleteVehicle disconnects a vehicle, for whoever connected it, by either
// credential. Anybody else hears that there is none.
func (s *Server) deleteVehicle(w http.ResponseWriter, r *http.Request) {
	token, ok := tokenID(w, r)
	if !ok {
		return
	}
	c, ok := s.caller(w, r, identity.ScopeWrite)
	if !ok || !s.allow(w, c) {
		return
	}
	found, err := s.Store.Delete(r.Context(), token, c.DID, c.Wallet)
	if err != nil {
		s.unavailable(w, r, "delete the link", err)
		return
	}
	if !found {
		fail(w, http.StatusNotFound, "not-connected", "you have no such vehicle connected")
		return
	}
	s.reload(r)
	w.WriteHeader(http.StatusNoContent)
}

// reload is a courtesy: every pod reloads within a second or so anyway.
func (s *Server) reload(r *http.Request) {
	if err := s.Reload(context.WithoutCancel(r.Context())); err != nil {
		s.Log.Warn("reloading the links after a write", "err", clean.Error(err))
	}
}

func (s *Server) caller(w http.ResponseWriter, r *http.Request, scope string) (caller, bool) {
	c, err := s.Auth.caller(r, scope)
	switch {
	case errors.Is(err, errUnavailable):
		s.unavailable(w, r, "check the credentials", err)
	case err != nil:
		// The reason names the caller's own mistake and nothing it didn't send.
		w.Header().Set("WWW-Authenticate", "DPoP")
		fail(w, http.StatusUnauthorized, "unauthorized", clean.Text(err.Error()))
	}
	return c, err == nil
}

func (s *Server) allow(w http.ResponseWriter, c caller) bool {
	n := s.WritesPerMinute
	if n == 0 {
		n = 60
	}
	for _, who := range []string{c.DID, c.Wallet} {
		if who != "" && !s.writes.allow(who, n) {
			w.Header().Set("Retry-After", "60")
			fail(w, http.StatusTooManyRequests, "too-many-requests", "too many changes; wait a minute")
			return false
		}
	}
	return true
}

// unavailable is for a check that could not be made. The cause is the relay's or
// its neighbours', so it is logged and not told; the log names no person.
func (s *Server) unavailable(w http.ResponseWriter, r *http.Request, what string, err error) {
	if r.Context().Err() == nil || !errors.Is(err, context.Canceled) {
		s.Log.Error("request not answered", "what", what, "err", clean.Error(err))
	}
	w.Header().Set("Retry-After", "10")
	fail(w, http.StatusServiceUnavailable, "unavailable", "this can't be checked right now; try again")
}

// tokenID reads the path's token id: a plain decimal that fits the store.
func tokenID(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	v := r.PathValue("token")
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil || n == 0 || n > math.MaxInt64 || strconv.FormatUint(n, 10) != v {
		fail(w, http.StatusBadRequest, "bad-request", "the token id is not a number")
		return 0, false
	}
	return n, true
}

func read(w http.ResponseWriter, r *http.Request, into any) bool {
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
		fail(w, http.StatusUnsupportedMediaType, "bad-request", "send application/json")
		return false
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		if errors.As(err, new(*http.MaxBytesError)) {
			fail(w, http.StatusRequestEntityTooLarge, "bad-request", "the body is too large")
		} else {
			fail(w, http.StatusBadRequest, "bad-request", "the body could not be read")
		}
		return false
	}
	if err := json.Unmarshal(b, into); err != nil {
		fail(w, http.StatusBadRequest, "bad-request", "the body is not the JSON this takes")
		return false
	}
	return true
}

func fail(w http.ResponseWriter, status int, code, message string) {
	answer(w, status, map[string]string{"error": code, "message": message})
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// limiter allows each caller so many calls a minute.
type limiter struct {
	mu   sync.Mutex
	by   map[string]*rate.Limiter
	from time.Time
}

func (l *limiter) allow(who string, perMinute int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	// A caller with its whole allowance back is as good as new.
	if l.by == nil || now.Sub(l.from) > 2*time.Minute {
		for k, v := range l.by {
			if v.TokensAt(now) >= float64(perMinute) {
				delete(l.by, k)
			}
		}
		if l.by == nil {
			l.by = map[string]*rate.Limiter{}
		}
		l.from = now
	}
	if l.by[who] == nil {
		l.by[who] = rate.NewLimiter(rate.Limit(float64(perMinute)/60), perMinute)
	}
	return l.by[who].AllowN(now, 1)
}
