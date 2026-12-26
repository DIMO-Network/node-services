package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fixture struct {
	t   *testing.T
	st  store.Store
	app *fiber.App
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWith(t, storetest.Memory(t), 0)
}

// newFixtureWith serves st, capping each DID's log at maxOps operations (the
// default when zero).
func newFixtureWith(t *testing.T, st store.Store, maxOps int) *fixture {
	t.Helper()
	return newFixtureOn(t, fiber.New(fiber.Config{DisableStartupMessage: true}), st, maxOps)
}

// newFixtureOn is newFixtureWith on an app with settings of its own.
func newFixtureOn(t *testing.T, app *fiber.App, st store.Store, maxOps int) *fixture {
	t.Helper()

	log := zerolog.Nop()
	app.Get("/export", NewExportHandler(st, 100, log).Handle)
	app.Post("/:did", NewSubmitHandler(st, did.NetworkProd, maxOps, log).Handle)
	app.Get("/registry/entries", NewEntriesHandler(log).Handle(st))
	resolve := NewResolveHandler(log)
	app.Get("/:did", resolve.HandleResolve(st))
	app.Get("/:did/data", resolve.HandleData(st))
	app.Get("/:did/control", resolve.HandleControl(st))
	app.Get("/:did/log/audit", NewAuditHandler(log).Handle(st))

	return &fixture{t: t, st: st, app: app}
}

func (f *fixture) do(req *http.Request) (int, []byte) {
	f.t.Helper()
	resp, err := f.app.Test(req, -1)
	require.NoError(f.t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(f.t, err)
	return resp.StatusCode, body
}

func (f *fixture) get(path string) (int, []byte) {
	return f.do(httptest.NewRequest(http.MethodGet, path, nil))
}

func (f *fixture) post(path string, body []byte) (int, []byte) {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return f.do(req)
}

// newDID submits a genesis operation and returns the DID and its head CID.
func (f *fixture) newDID() (string, string) {
	f.t.Helper()

	key, didKey := optest.NewSigner(f.t)

	op := &did.Operation{
		Type:                did.OpTypeCreate,
		RotationKeys:        []string{didKey},
		VerificationMethods: map[string]string{"signing": didKey},
		AlsoKnownAs:         []string{"at://alice.dimo.zone"},
		Services:            map[string]did.Service{"storage": {Type: "DimoStorageNode", Endpoint: "https://node7.dimo.zone"}},
	}
	optest.Sign(f.t, key, op)

	didStr, err := did.DeriveFromGenesis(op)
	require.NoError(f.t, err)

	raw, err := json.Marshal(op)
	require.NoError(f.t, err)
	status, body := f.post("/"+didStr, raw)
	require.Equal(f.t, http.StatusOK, status, string(body))

	var out struct {
		CID string `json:"cid"`
	}
	require.NoError(f.t, json.Unmarshal(body, &out))
	return didStr, out.CID
}

func TestResolve(t *testing.T) {
	f := newFixture(t)
	didStr, cid := f.newDID()

	status, body := f.get("/" + didStr)
	require.Equal(t, http.StatusOK, status, string(body))
	var doc did.DIDDocument
	require.NoError(t, json.Unmarshal(body, &doc))
	assert.Equal(t, didStr, doc.ID)
	require.Len(t, doc.VerificationMethod, 1)
	require.Len(t, doc.Service, 1)
	assert.Nil(t, doc.DimoControl, "an uncontrolled DID has no control summary")

	status, body = f.get("/did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa")
	assert.Equal(t, http.StatusNotFound, status)
	assert.Contains(t, string(body), "DID not found")

	// Data.
	status, body = f.get("/" + didStr + "/data")
	require.Equal(t, http.StatusOK, status, string(body))
	var data map[string]any
	require.NoError(t, json.Unmarshal(body, &data))
	assert.Equal(t, didStr, data["did"])
	assert.Equal(t, cid, data["cid"])
	assert.Nil(t, data["controlCommitment"])
	assert.Empty(t, data["eras"])

	status, _ = f.get("/did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa/data")
	assert.Equal(t, http.StatusNotFound, status)

	// Control.
	status, body = f.get("/" + didStr + "/control")
	require.Equal(t, http.StatusOK, status, string(body))
	assert.Contains(t, string(body), didStr)

	status, _ = f.get("/did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa/control")
	assert.Equal(t, http.StatusNotFound, status)
}

func TestAudit(t *testing.T) {
	f := newFixture(t)
	didStr, cid := f.newDID()

	status, body := f.get("/" + didStr + "/log/audit")
	require.Equal(t, http.StatusOK, status, string(body))

	var entries []map[string]any
	require.NoError(t, json.Unmarshal(body, &entries))
	require.Len(t, entries, 1)
	assert.Equal(t, didStr, entries[0]["did"])
	assert.Equal(t, cid, entries[0]["cid"])
	assert.NotEmpty(t, entries[0]["createdAt"])

	status, body = f.get("/did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa/log/audit")
	assert.Equal(t, http.StatusNotFound, status)
	assert.Contains(t, string(body), "DID not found")
}

// decodeLines decodes a page of the export as strictly as a mirror does.
func decodeLines(t *testing.T, body []byte) []did.Line {
	t.Helper()
	var lines []did.Line
	for l := range strings.Lines(string(body)) {
		line, err := did.DecodeLine([]byte(l))
		require.NoError(t, err)
		lines = append(lines, line)
	}
	return lines
}

func TestExport(t *testing.T) {
	f := newFixture(t)
	first, _ := f.newDID()
	second, _ := f.newDID()

	status, body := f.get("/export")
	require.Equal(t, http.StatusOK, status)

	lines := decodeLines(t, body)
	require.Len(t, lines, 3)
	require.NotNil(t, lines[0].Entry, "registry entry 1 is part of the log")
	assert.Equal(t, first, lines[1].Op.DID)

	// Cursor.
	status, body = f.get("/export?after=2")
	require.Equal(t, http.StatusOK, status)
	lines = decodeLines(t, body)
	require.Len(t, lines, 1)
	assert.Equal(t, second, lines[0].Op.DID)

	// A limit past the page size falls back to the page size rather than failing.
	status, body = f.get("/export?limit=100000")
	assert.Equal(t, http.StatusOK, status)
	assert.Len(t, decodeLines(t, body), 3)

	status, body = f.get("/export?after=banana")
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, string(body), "invalid 'after' parameter")
}

func TestSubmit_Rejections(t *testing.T) {
	f := newFixture(t)
	didStr, cid := f.newDID()

	status, body := f.post("/did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa", []byte("{not json"))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, string(body), "invalid operation JSON")

	// Genesis whose derived DID is not the one in the URL.
	key, didKey := optest.NewSigner(t)
	op := &did.Operation{
		Type:                did.OpTypeCreate,
		RotationKeys:        []string{didKey},
		VerificationMethods: map[string]string{"signing": didKey},
	}
	optest.Sign(t, key, op)
	raw, err := json.Marshal(op)
	require.NoError(t, err)
	status, body = f.post("/did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa", raw)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, string(body), "DID mismatch")

	// Unsigned genesis.
	unsigned := *op
	unsigned.Sig = ""
	raw, err = json.Marshal(&unsigned)
	require.NoError(t, err)
	status, body = f.post("/did:dimo:bbbbbbbbbbbbbbbbbbbbbbbb", raw)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, string(body), "invalid signature")

	// Update with a stale prev.
	stale := &did.Operation{
		Type:                did.OpTypeCreate,
		RotationKeys:        []string{didKey},
		VerificationMethods: map[string]string{"signing": didKey},
		Prev:                strPtr("bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
	}
	optest.Sign(t, key, stale)
	raw, err = json.Marshal(stale)
	require.NoError(t, err)
	status, body = f.post("/"+didStr, raw)
	assert.Equal(t, http.StatusConflict, status)
	assert.Contains(t, string(body), cid)

	// Update signed by a key that is not a rotation key of the current state.
	intruderKey, _ := optest.NewSigner(t)
	intruder := *stale
	intruder.Prev = &cid
	optest.Sign(t, intruderKey, &intruder)
	raw, err = json.Marshal(&intruder)
	require.NoError(t, err)
	status, body = f.post("/"+didStr, raw)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, string(body), "invalid signature")

	// Update with no prev at all.
	noPrev := *op
	noPrev.Prev = nil
	raw, err = json.Marshal(&noPrev)
	require.NoError(t, err)
	status, body = f.post("/"+didStr, raw)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, string(body), "previous CID")
}

// A second genesis for a DID that already exists must not land, even if the
// existence check that routes it to handleCreate raced with the first write.
func TestSubmit_DuplicateGenesisIsRejected(t *testing.T) {
	f := newFixture(t)
	didStr, cid := f.newDID()

	log, err := f.st.GetLog(context.Background(), didStr)
	require.NoError(t, err)
	require.Len(t, log, 1)

	err = errOf(f.st.AppendAfter(context.Background(), classical(didStr, "", "second-genesis", &log[0].Operation)))
	assert.ErrorIs(t, err, store.ErrHeadChanged)

	log, err = f.st.GetLog(context.Background(), didStr)
	require.NoError(t, err)
	require.Len(t, log, 1)
	assert.Equal(t, cid, log[0].CID)
}

func strPtr(s string) *string { return &s }

// Every export line carries its seq, the response carries the head seq, and
// createdAt is the instant the audit log serves, at full precision.
func TestExport_CarriesSeq(t *testing.T) {
	f := newFixture(t)
	first, _ := f.newDID()
	f.newDID()

	resp, err := f.app.Test(httptest.NewRequest(http.MethodGet, "/export", nil), -1)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, "3", resp.Header.Get(SeqHeader))
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	lines := decodeLines(t, body)
	require.Len(t, lines, 3)
	for i, l := range lines {
		assert.Equal(t, int64(i+1), l.Seq())
	}

	status, raw := f.get("/" + first + "/log/audit")
	require.Equal(t, http.StatusOK, status)
	var audit []struct {
		CreatedAt string `json:"createdAt"`
	}
	require.NoError(t, json.Unmarshal(raw, &audit))
	assert.Equal(t, audit[0].CreatedAt, lines[1].Op.CreatedAt)

	// An empty page still says where the head is.
	resp, err = f.app.Test(httptest.NewRequest(http.MethodGet, "/export?after=3", nil), -1)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, "3", resp.Header.Get(SeqHeader))
}

// A submit answers the seq and the time its operation was stored at.
func TestSubmit_ReturnsSeq(t *testing.T) {
	f := newFixture(t)
	o := f.ownedDID()
	status, body := o.submit(f, plainUpdate(o, "at://seq"))
	require.Equal(t, http.StatusOK, status, string(body))
	var out struct {
		DID       string `json:"did"`
		CID       string `json:"cid"`
		Seq       int64  `json:"seq"`
		CreatedAt string `json:"createdAt"`
	}
	require.NoError(t, json.Unmarshal(body, &out))
	assert.Equal(t, o.did, out.DID)
	assert.Equal(t, int64(3), out.Seq, "registry entry 1 and the genesis came before")
	rec, err := f.st.GetLatest(context.Background(), o.did)
	require.NoError(t, err)
	assert.Equal(t, out.CID, rec.CID)
	assert.Equal(t, did.FormatCreatedAt(rec.CreatedAt), out.CreatedAt)
}
