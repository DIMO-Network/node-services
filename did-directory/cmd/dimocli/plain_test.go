package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui/signuitest"
)

// The commands that ask for nothing show what a service answers and what a file says too.
// None of it gives the terminal an order or adds a line, and a JSON text in it stays one
// on its line: scripts/demo.sh reads the refusals of dauth and dq from there.
func TestOlderCommandsShowNothingRaw(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	const d = "did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa"
	wallet := walletOf(t, 0x11)
	current := person(wallet.DIDKey())
	hostile, err := json.Marshal(signuitest.Hostile)
	require.NoError(t, err)
	refusal := `{"error":"exclusive_hold","error_description":` + string(hostile) + `}`

	// The directory's reads are good, and everything else that anybody answers is hostile.
	answers := func(status int, body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			switch {
			case serveHealth(w, req, did.NetworkProd):
			case strings.HasSuffix(req.URL.Path, "/log/audit"):
				_ = json.NewEncoder(w).Encode([]map[string]any{{"cid": "bafyprev", "operation": current}})
			default:
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
			}
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	text := answers(http.StatusBadRequest, signuitest.Hostile)
	object := answers(http.StatusBadRequest, refusal)
	receipt := answers(http.StatusOK, `{"did":`+string(hostile)+`,"cid":`+string(hostile)+`}`)
	doc := answers(http.StatusOK, `{"id":`+string(hostile)+`,"alsoKnownAs":[`+string(hostile)+`]}`)
	graph := answers(http.StatusOK, `{"data":{"x":`+string(hostile)+"},\r\"errors\":[{\"message\":"+string(hostile)+`}]}`)
	data := answers(http.StatusOK, "{\"data\":{\"x\":\r"+string(hostile)+`}}`)
	file := func(name, content string) string {
		path := filepath.Join(home, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}

	const agreement = `{"$type":"network.dimo.agreement","id":"a","assigner":"` + d + `","assignee":"did:dimo:bbbbbbbbbbbbbbbbbbbbbbbb",
		"target":{"vehicle":"did:dimo:cccccccccccccccccccccccc"},"services":[{"code":"rental"}],"window":{"from":"2027-03-01T00:00:00Z","to":"2027-03-02T00:00:00Z"},"state":"booked"}`
	query := []string{"query", "--did", d, "--vehicle", d, "--abilities", "x", "--query", "{x}", "--token", "t", "--dq"}
	exchange := []string{"exchange", "--did", d, "--vehicle", d, "--abilities", "x", "--dauth"}
	for name, c := range map[string]struct {
		args []string
		code int
		json bool // the refusal is there for a script
	}{
		"resolve, refused":       {[]string{"resolve", "--server", text, d}, 1, false},
		"resolve, refused, JSON": {[]string{"resolve", "--server", object, d}, 1, true},
		"resolve":                {[]string{"resolve", "--server", doc, d}, 0, false},
		"update":                 {[]string{"update", "--server", receipt, "--did", d, "--org-host", "https://host.example"}, 0, false},
		"update, refused":        {[]string{"update", "--server", object, "--did", d, "--org-host", "https://host.example"}, 1, true},
		"rotate":                 {[]string{"rotate", "--server", receipt, "--did", d}, 0, false},
		"rotate, refused":        {[]string{"rotate", "--server", text, "--did", d}, 1, false},
		"app set":                {[]string{"app", "set", d, "--name", "x", "--server", receipt}, 0, false},
		"create":                 {[]string{"create", "--server", receipt}, 0, false},
		"create, refused":        {[]string{"create", "--server", object}, 1, true},
		"signin, refused":        {[]string{"signin", "--server", receipt, "--dauth", object, "--did", d}, 1, true},
		"exchange, refused":      {append(exchange, object), 1, true},
		"exchange, refused, raw": {append(exchange, text), 1, false},
		"query, refused":         {append(query, object), 1, true},
		"query, errors":          {append(query, graph), 1, false},
		"query":                  {append(query, data), 0, false},
		"booking, a bad file":    {[]string{"booking", "--did", d, "--agreement", file("agreement.json", `{"$type":`+string(hostile)+`}`)}, 1, false},
		"booking, no host":       {[]string{"booking", "--did", d, "--server", text, "--agreement", file("good.json", agreement)}, 1, false},
		"verify-proof":           {[]string{"verify-proof", "--no-anchors", "--file", file("proof.json", `{"at":`+string(hostile)+`}`)}, 1, false},
		"verify-proof, no file":  {[]string{"verify-proof", "--file", filepath.Join(home, signuitest.Hostile)}, 1, false},
		"pubkey":                 {[]string{"pubkey", signuitest.Hostile}, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			for _, verbose := range []string{"", "1"} {
				require.NoError(t, SaveKey(d, wallet.key)) // rotate replaces it
				cmd := exec.Command(os.Args[0], "-test.run=^TestDimocliMain$")
				cmd.Env = append(os.Environ(), "DIMOCLI_TEST_ARGS="+strings.Join(c.args, "\x1f"), "DIMO_VERBOSE="+verbose)
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				_ = cmd.Run()
				assert.Equal(t, c.code, cmd.ProcessState.ExitCode(), stderr.String())
				shown := stderr.String()
				if verbose != "" { // The frame of the dump is its own.
					shown = strings.NewReplacer("\x1b[0;35m", "", "\x1b[0;32m", "", "\x1b[0;31m", "", "\x1b[1m", "", "\x1b[0m", "", "\u2500", "").Replace(shown)
				}
				for _, text := range []string{stdout.String(), shown} {
					signuitest.Printable(t, text)
					for _, line := range strings.Split(text, "\n") {
						assert.False(t, strings.HasPrefix(strings.TrimSpace(line), "FORGED"), "a line of its own in %q", text)
					}
				}
				assert.Contains(t, stdout.String()+shown, "FORGED", "and it is shown")
				if out := stdout.Bytes(); bytes.HasPrefix(out, []byte("{")) {
					assert.True(t, json.Valid(out), "%s", out)
					assert.Contains(t, string(out), `\u202e`)
				}
				if c.json && verbose == "" {
					_, body, _ := strings.Cut(strings.TrimSpace(shown), "{")
					var e struct {
						Error string `json:"error"`
						Text  string `json:"error_description"`
					}
					require.NoError(t, json.Unmarshal([]byte("{"+body), &e), shown)
					assert.Equal(t, "exclusive_hold", e.Error)
					assert.Equal(t, signuitest.Hostile, e.Text, "the escapes are those of JSON")
				}
			}
		})
	}
}
