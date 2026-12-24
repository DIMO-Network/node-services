package webhooksender

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/internal/testenv"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/aarondl/null/v8"
	"github.com/stretchr/testify/require"
)

// TestReadme_SignatureCheck runs the README's check over what a receiver gets
// from vt: people copy it.
func TestReadme_SignatureCheck(t *testing.T) {
	t.Parallel()
	python, err := exec.LookPath("python3")
	if err != nil {
		testenv.Missing(t, "python3 is not here")
	}
	readme, err := os.ReadFile("../../../README.md")
	require.NoError(t, err)
	_, rest, ok := strings.Cut(string(readme), "```python\n")
	require.True(t, ok, "the README has no Python block")
	check, _, ok := strings.Cut(rest, "```")
	require.True(t, ok)

	passes := func(secret, timestamp, signature, body string) bool {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), python, "-I", "-c", check+`
import sys
_, secret, timestamp, signature, body = sys.argv
print(is_from_vt(secret, {"X-DIMO-Timestamp": timestamp, "X-DIMO-Signature": signature} if signature else {}, body.encode()))
`, secret, timestamp, signature, body).CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out)) == "True"
	}
	got := make(chan http.Header, 1)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got <- r.Header.Clone() }))
	defer endpoint.Close()
	const secret, body = "0a1b2c", `{"data":{"value":25,"unit":"°C"}}`
	sender := NewWebhookSender(endpoint.Client())
	require.NoError(t, sender.SendWebhookBody(t.Context(), &models.Trigger{TargetURI: endpoint.URL, SigningSecret: null.StringFrom(secret)}, []byte(body)))
	h := <-got
	timestamp, signature := h.Get("X-DIMO-Timestamp"), h.Get("X-DIMO-Signature")

	require.True(t, passes(secret, timestamp, signature, body), "it refuses what vt sent")
	require.False(t, passes("other", timestamp, signature, body))
	require.False(t, passes(secret, timestamp, signature, body+" "))
	require.False(t, passes(secret, timestamp, "", body), "no signature")
	old := strconv.FormatInt(time.Now().Unix()-600, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(old + "." + body))
	require.False(t, passes(secret, old, hex.EncodeToString(mac.Sum(nil)), body), "ten minutes old")
}
