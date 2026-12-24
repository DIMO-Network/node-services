package stall

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Without a hook the process ends, but not while the work goes on. It runs as a
// process of its own.
func TestWatch_EndsTheProcess(t *testing.T) {
	const limit, child = 500 * time.Millisecond, "STALL_TEST_CHILD"
	if os.Getenv(child) != "" {
		g := Watch("a commit", limit, nil)
		for range 8 {
			time.Sleep(limit / 5)
			g.Progress()
		}
		g.Allow(3 * limit)
		time.Sleep(3 * limit / 2)
		g.Progress()
		println("went on")
		time.Sleep(20 * limit)
		println("still there")
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), child+"=1")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "%s", out)
	assert.Equal(t, 1, exit.ExitCode())
	assert.Contains(t, string(out), "went on")
	assert.Contains(t, string(out), `"work":"a commit"`)
	assert.NotContains(t, string(out), "still there")
}
