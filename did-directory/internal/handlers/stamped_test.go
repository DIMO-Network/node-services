package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failingStore answers every append with err.
type failingStore struct {
	store.Store
	err error
}

func (s failingStore) AppendAfter(context.Context, store.AppendRequest) (*store.OperationRecord, error) {
	return nil, s.err
}

// What the store decides at the time it stamps becomes the answer: a 400 for the
// operation's fault, a 503 that asks for another try for the registry's, with no
// more than the reason, and an error in the log for whoever is on call.
func TestSubmit_StoreRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		err        error
		status     int
		text       string
		retryAfter string
	}{
		"after the sunset":   {&store.Refused{Err: did.ErrClassicalAfterSunset}, http.StatusBadRequest, did.ErrClassicalAfterSunset.Error(), ""},
		"the controller":     {&store.Refused{Err: did.ErrStaleControllerHead}, http.StatusBadRequest, did.ErrStaleControllerHead.Error(), ""},
		"the skew":           {&store.Refused{Err: errors.New("effectiveAt must be within 5m0s of the directory clock")}, http.StatusBadRequest, "effectiveAt must be within 5m0s of the directory clock", ""},
		"the write gate":     {fmt.Errorf("%w: entry 2 is not stored", store.ErrWriteGate), http.StatusServiceUnavailable, did.ErrWriteGate.Error(), "5"},
		"the freeze":         {store.ErrClassicalFrozen, http.StatusServiceUnavailable, did.ErrClassicalFrozen.Error(), "5"},
		"the clocks":         {fmt.Errorf("%w: by 3s", store.ErrClockSkew), http.StatusServiceUnavailable, did.ErrClockSkew.Error(), "5"},
		"the receipt key":    {fmt.Errorf("%w: seq 7", store.ErrReceiptKeyNotInForce), http.StatusServiceUnavailable, did.ErrReceiptKeyNotInForce.Error(), "5"},
		"the entries":        {fmt.Errorf("%w: stored registry entry 2", store.ErrEntriesUnfit), http.StatusServiceUnavailable, "the stored registry entries do not fit this process's settings", "5"},
		"a database failure": {errors.New("connection refused"), http.StatusInternalServerError, "failed to store operation", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var logged bytes.Buffer
			app := fiber.New(fiber.Config{DisableStartupMessage: true})
			app.Post("/:did", NewSubmitHandler(failingStore{storetest.Memory(t), c.err}, did.NetworkProd, 0, zerolog.New(&logged)).Handle)
			op, d := newAppKey(t).genesis(t, map[string]did.Service{})
			resp, err := app.Test(httptest.NewRequest(http.MethodPost, "/"+d, bytes.NewReader(mustJSON(t, op))), -1)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			var body bytes.Buffer
			_, err = body.ReadFrom(resp.Body)
			require.NoError(t, err)

			assert.Equal(t, c.status, resp.StatusCode)
			assert.JSONEq(t, string(mustJSON(t, map[string]string{"error": c.text})), body.String())
			assert.Equal(t, c.retryAfter, resp.Header.Get("Retry-After"))
			if c.status == http.StatusBadRequest {
				assert.Empty(t, logged.String())
			} else {
				assert.Contains(t, logged.String(), `"level":"error"`)
				assert.Contains(t, logged.String(), c.err.Error())
				assert.Contains(t, logged.String(), d)
			}
		})
	}
}

// rivalStore lets another writer in between the checks and the append.
type rivalStore struct {
	store.Store
	rival   store.AppendRequest
	headErr error
}

func (s rivalStore) AppendAfter(ctx context.Context, req store.AppendRequest) (*store.OperationRecord, error) {
	if _, err := s.Store.AppendAfter(ctx, s.rival); err != nil {
		return nil, fmt.Errorf("the rival: %w", err)
	}
	return s.Store.AppendAfter(ctx, req)
}

func (s rivalStore) Head(ctx context.Context, d string) (*did.Operation, string, bool, error) {
	if s.headErr != nil {
		return nil, "", false, s.headErr
	}
	return s.Store.Head(ctx, d)
}

// Whoever loses a race is told what the DID's head is by now, not the one that their
// operation named, which they know. It can be their own operation, if something on the
// way sent it twice. When that cannot be read the answer is still that another one was
// first.
func TestSubmit_LostRaceNamesTheHead(t *testing.T) {
	storetest.Each(t, func(t *testing.T, _ *storetest.Fixture, st store.Store) {
		f := newFixtureWith(t, st, 0)
		o := f.ownedDID()
		head := o.head
		update := func(name, prev string) *did.Operation {
			return optest.Sign(t, o.key, after(plainUpdate(o, name), did.OpTypeCreate, prev))
		}
		mine, theirs := update("at://mine", head), update("at://theirs", head)
		k := newAppKey(t)
		genesis, made := k.genesis(t, map[string]did.Service{})
		cidOf := func(op *did.Operation) string {
			cid, err := did.ComputeCID(op)
			require.NoError(t, err)
			return cid
		}

		race := rivalStore{Store: st, rival: classical(o.did, head, cidOf(theirs), theirs)}
		status, body := newFixtureWith(t, race, 0).postOp("/"+o.did, mine)
		assert.Equal(t, http.StatusConflict, status)
		assert.JSONEq(t, `{"error":"prev CID does not match current head","expected":"`+cidOf(theirs)+`"}`, string(body))

		race.rival = classical(made, "", cidOf(genesis), genesis)
		status, body = newFixtureWith(t, race, 0).postOp("/"+made, genesis)
		assert.Equal(t, http.StatusConflict, status)
		assert.JSONEq(t, `{"error":"DID already exists","expected":"`+cidOf(genesis)+`"}`, string(body))

		again := update("at://again", cidOf(theirs))
		race = rivalStore{Store: st, rival: classical(o.did, cidOf(theirs), "another", again), headErr: errors.New("connection refused")}
		status, body = newFixtureWith(t, race, 0).postOp("/"+o.did, again)
		assert.Equal(t, http.StatusConflict, status)
		assert.JSONEq(t, `{"error":"prev CID does not match current head"}`, string(body))
	})
}

// The sunset that a submission is held to is the one in the store, from the
// request after it was applied on.
func TestSubmit_SunsetInForce(t *testing.T) {
	fx := storetest.New(t)
	f := newFixtureWith(t, fx.Memory(t), 0)
	k, pq := newAppKey(t), newPQKey(t)
	op, d := k.genesis(t, map[string]did.Service{})
	status, body := f.postOp("/"+d, op)
	require.Equal(t, http.StatusOK, status, string(body))
	head := cidOf(t, body)

	past := time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05Z")
	_, err := f.st.ApplyEntry(context.Background(), fx.Sign(did.KindSunset, &past, nil, nil), false)
	require.NoError(t, err)
	late := k.sign(t, after(person(pq.did), did.OpTypeCreate, head))
	// It does not get as far as the store's locks, nor past them.
	for _, st := range []store.Store{f.st, failingStore{f.st, errors.New("the store was asked to append")}} {
		status, body = newFixtureWith(t, st, 0).postOp("/"+d, late)
		assert.Equal(t, http.StatusBadRequest, status)
		assert.JSONEq(t, `{"error":"`+did.ErrClassicalAfterSunset.Error()+`"}`, string(body))
	}

	locked := pq.sign(t, person(pq.did))
	d, err = did.DeriveFromGenesis(locked)
	require.NoError(t, err)
	status, body = f.postOp("/"+d, locked)
	assert.Equal(t, http.StatusOK, status, string(body))
	fx.Verify(t, exported(t, f))
}

// A name with a NUL character is signed like any other, and is stored and served
// as it was signed, whichever store it is.
func TestSubmit_NULInAString(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		f := newFixtureWith(t, st, 0)
		k := newAppKey(t)
		op := person(k.did)
		op.AlsoKnownAs = []string{"at://a\x00b", "\x00"}
		d, err := did.DeriveFromGenesis(k.sign(t, op))
		require.NoError(t, err)
		status, body := f.postOp("/"+d, op)
		require.Equal(t, http.StatusOK, status, string(body))
		lines := exported(t, f)
		fx.Verify(t, lines)
		assert.Equal(t, op.AlsoKnownAs, lines[1].Op.Operation.AlsoKnownAs)
		cid, err := did.ComputeCID(&lines[1].Op.Operation)
		require.NoError(t, err)
		assert.Equal(t, lines[1].Op.CID, cid)
	})
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

// exported is the whole log as /export serves it.
func exported(t *testing.T, f *fixture) []did.Line {
	t.Helper()
	status, body := f.get("/export")
	require.Equal(t, http.StatusOK, status)
	return decodeLines(t, body)
}
