package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A line is the text that encoding/json gives for it, whatever encoder fiber is
// set up with: every verifier refuses any other text (did.ErrNonCanonical).
func TestLinesAreNotLeftToFibersEncoder(t *testing.T) {
	app := fiber.New(fiber.Config{DisableStartupMessage: true, JSONEncoder: func(v any) ([]byte, error) {
		return json.MarshalIndent(v, "", "  ")
	}})
	f := newFixtureOn(t, app, storetest.Memory(t), 0)
	d, _ := f.newDID()
	status, body := f.get("/" + d + "/data")
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, string(body), "\n  ", "the encoder is in use")

	lines := exported(t, f)
	require.Len(t, lines, 2)
	entry, op := mustJSON(t, lines[0].Entry), mustJSON(t, lines[1].Op)
	for path, want := range map[string]string{
		"/export":              string(entry) + "\n" + string(op) + "\n",
		"/registry/entries":    "[" + string(entry) + "]",
		"/" + d + "/log/audit": "[" + string(op) + "]",
	} {
		status, body := f.get(path)
		assert.Equal(t, http.StatusOK, status, path)
		assert.Equal(t, want, string(body), path)
	}
}

// brokenExport has a record in the middle of its log that cannot be written.
type brokenExport struct{ store.Store }

func (s brokenExport) Export(ctx context.Context, after int64, limit int) ([]did.Line, error) {
	lines, err := s.Store.Export(ctx, after, limit)
	return append(append([]did.Line{}, lines[0], did.Line{}), lines[1:]...), err
}

// A record that cannot be written fails the request. Without it the reader would
// see a gap like any other and pass the record for good.
func TestExportLeavesNoRecordOut(t *testing.T) {
	st := storetest.Memory(t)
	newFixtureWith(t, st, 0).newDID()
	var logged bytes.Buffer
	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Get("/export", NewExportHandler(brokenExport{st}, 100, zerolog.New(&logged)).Handle)

	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/export", nil), -1)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Equal(t, `{"error":"internal error"}`, string(body))
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Empty(t, resp.Header.Get(SeqHeader))
	assert.Contains(t, logged.String(), "a line is an operation's or an entry's")
}
