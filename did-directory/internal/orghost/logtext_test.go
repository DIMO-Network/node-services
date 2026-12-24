package orghost

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/internal/jwks"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// plainLines asserts every line written is printable ASCII and short, and
// returns how many there are.
func (l *lockedBuffer) plainLines(t *testing.T, longest int) int {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	lines := strings.Split(strings.TrimSuffix(l.b.String(), "\n"), "\n")
	for _, line := range lines {
		assert.LessOrEqual(t, len(line), longest)
		assert.Equal(t, -1, strings.IndexFunc(line, func(r rune) bool { return r < ' ' || r > '~' }), "%.300q", line)
	}
	return len(lines)
}

func TestLogText(t *testing.T) {
	for in, want := range map[string]string{
		"did:dimo:car": "did:dimo:car", `say "it's"\n`: `say "it's"\n`,
		"a\nb\x1b[31m\x00": `a\nb\x1b[31m\x00`, "\u202egnp.exe\u2028": `\u202egnp.exe\u2028`, "\xff": `\ufffd`, "\x7f": `\x7f`,
	} {
		assert.Equal(t, want, logText(in))
		assert.Equal(t, want, logName(in))
	}
	assert.Equal(t, strings.Repeat("a", maxLogText)+"... (88 bytes more)", logText(strings.Repeat("a", 600)))
	assert.Less(t, len(logText(strings.Repeat("\u202e", 10_000))), maxLogText+40)
	assert.Empty(t, logErr(nil))

	// A name too long for a line can still be told from another and looked for.
	a, b := longDID(3000), longDID(2999)+"b"
	assert.Less(t, len(logName(a)), 300)
	assert.True(t, strings.HasPrefix(logName(a), "did:dimo:aaaa"))
	assert.Equal(t, logName(a), logName(strings.Clone(a)))
	assert.NotEqual(t, logName(a), logName(b))

	names := logAbilities(manyAbilities(500))
	assert.Less(t, len(strings.Join(names, "")), maxLogAbilities+40)
	assert.Contains(t, names[len(names)-1], "more)")
	assert.Equal(t, []string{"telemetry:read"}, logAbilities([]string{"telemetry:read"}))
}

// downDirectory answers err while it is set.
type downDirectory struct {
	ControlSource
	err error
}

func (d *downDirectory) Control(ctx context.Context, did string) (*control.State, error) {
	if d.err != nil {
		return nil, d.err
	}
	return d.ControlSource.Control(ctx, did)
}

// Whatever a registered node puts in a request it may make, the line about it
// is short and plain.
func TestAuthorize_NodesLogLinesAreBoundedAndPlain(t *testing.T) {
	var buf lockedBuffer
	dir := &downDirectory{}
	h := newLimitedHost(t, &buf, func(o *Options) { dir.ControlSource, o.Control = o.Control, dir })
	nasty := "\n{\"level\":\"info\"}\x1b[2J\u202e"
	abilities := make([]string, maxAuthorizeAbilities)
	for i := range abilities {
		abilities[i] = strings.Repeat("\u2028", maxAbilityLength/3)
	}
	for _, req := range []AuthorizeRequest{
		{Caller: "did:x:" + strings.Repeat(nasty, 100), Vehicle: longDID(maxDIDLength), Abilities: abilities},
		{Caller: longDID(maxCallerLength), Vehicle: "did:dimo:car", Abilities: abilities, AnyGrant: true},
		{Caller: renter, Vehicle: "did:dimo:car", Abilities: abilities, URI: "at://did:x:" + nasty + "/" + strings.Repeat(nasty, 50) + "/k"},
	} {
		require.NoError(t, req.validate(), "a request the host takes")
		for _, err := range []error{nil, errors.New(strings.Repeat(nasty, 1000))} {
			dir.err = err
			h.clock = h.clock.Add(time.Hour) // past the cached control state
			_, _, err := h.send(http.MethodPost, "/authorize", h.node("n1", din1DID), req)
			require.NoError(t, err)
		}
	}
	assert.Equal(t, 6, buf.plainLines(t, 2500), "one line for each answer")
}

// The log says who was granted what, as it was asked.
func TestAuthorize_LogsNamesInUseUnchanged(t *testing.T) {
	var buf lockedBuffer
	h := newLimitedHost(t, &buf)
	const car = "did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:42"
	_, _, err := h.send(http.MethodPost, "/authorize", h.node("n1", din1DID), AuthorizeRequest{Caller: "did:web:example.com%3A3000:u", Vehicle: car, Abilities: []string{"telemetry:read"}})
	require.NoError(t, err)
	lines := buf.lines(t)
	require.Len(t, lines, 1)
	assert.Equal(t, "n1", lines[0]["node"])
	assert.Equal(t, "did:web:example.com%3A3000:u", lines[0]["caller"])
	assert.Equal(t, car, lines[0]["vehicle"])
}

// A node's dauth chooses what it answers a fetch of its keys with, headers
// included. None of it makes a long line, and there is one line a minute
// however often the node calls.
func TestMultiIssuer_FailedFetchLinesAreBounded(t *testing.T) {
	for name, answer := range map[string]http.HandlerFunc{
		"huge location": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/"+strings.Repeat("a", 9<<20))
			w.WriteHeader(http.StatusFound)
		},
		"location within the header limit": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://x.example/"+strings.Repeat("%0A", 3000))
			w.WriteHeader(http.StatusFound)
		},
		"status line": func(w http.ResponseWriter, _ *http.Request) {
			c, _, _ := w.(http.Hijacker).Hijack()
			_, _ = c.Write([]byte("HTTP/1.1 500 " + strings.Repeat("\u202e", 3000) + "\r\nContent-Length: 0\r\n\r\n"))
			_ = c.Close()
		},
		"not HTTP": func(w http.ResponseWriter, _ *http.Request) {
			c, _, _ := w.(http.Hijacker).Hijack()
			_, _ = c.Write([]byte(strings.Repeat("\x1b[2J", 1<<20) + "\r\n"))
			_ = c.Close()
		},
		"not a key set": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"keys":"` + strings.Repeat("\u202e", 5000) + `"}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(answer)
			defer srv.Close()
			f := newRegFixture(t)
			var buf lockedBuffer
			f.reg.log = zerolog.New(&buf)
			allow := func(string, string, syscall.RawConn) error { return nil }
			f.auth.newRemoteFetch = func(string) func(context.Context) ([]byte, error) {
				return jwks.Fetch(remoteJWKSClient(allow), srv.URL, maxRemoteJWKSBytes)
			}
			for range 10 {
				_, err := f.nodeToken(t, din1DID)
				require.ErrorIs(t, err, ErrUnauthenticated)
			}
			assert.Equal(t, 1, buf.plainLines(t, 1200))
			assert.NotEmpty(t, buf.lines(t)[0]["error"])
			f.clock.advance(61 * time.Second)
			require.NoError(t, f.reg.Reload(t.Context()))
			for range 10 {
				_, _ = f.nodeToken(t, din1DID)
			}
			assert.Equal(t, 2, buf.plainLines(t, 1200))
		})
	}
}

// A registration's DIDs and URLs come from the node, through node-control.
func TestAdminIssuers_AuditLinesAreBoundedAndPlain(t *testing.T) {
	var buf lockedBuffer
	h := newRegistryHost(t, nil, logTo(&buf))
	bad := nodeReg("n1", "did:x:"+strings.Repeat("\u202e\n", 400))
	bad.DauthIssuer = "https://dauth.n1.example/" + strings.Repeat("\x1b", 1000)
	status, _ := h.putReg(h.nc(), bad)
	assert.Equal(t, http.StatusBadRequest, status)
	good := nodeReg("n1", longDID(maxDIDLength), longDID(maxDIDLength-1), "did:x:"+strings.Repeat("\u202e\n", 400))
	h.makeDIDs(good)
	for range 2 {
		status, body := h.putReg(h.nc(), good)
		require.Equal(t, http.StatusOK, status, body)
	}
	assert.Equal(t, 3, buf.plainLines(t, 5000))
}
