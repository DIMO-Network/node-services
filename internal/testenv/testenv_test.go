package testenv

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// ended is a testing.TB that records how a test ended and goes on.
type ended struct {
	testing.TB
	how string
}

func (e *ended) Helper()               {}
func (e *ended) Skip(...any)           { e.end("skipped") }
func (e *ended) Fatalf(string, ...any) { e.end("failed") }

// end keeps the first one: a real test ends there.
func (e *ended) end(how string) {
	if e.how == "" {
		e.how = how
	}
}

func TestWithoutTheSetting(t *testing.T) {
	const name = "NODE_SERVICES_TESTENV_TEST"
	for _, c := range []struct{ ci, value, need, want string }{
		{ci: "", value: "", need: "skipped", want: ""},
		{ci: "true", value: "", need: "failed", want: "failed"},
		{ci: "", value: "x"},
		{ci: "true", value: "x"},
	} {
		t.Setenv("CI", c.ci)
		t.Setenv(name, c.value)
		need, want := &ended{TB: t}, &ended{TB: t}
		assert.Equal(t, c.value, Need(need, name))
		assert.Equal(t, c.value, Want(want, name))
		assert.Equal(t, c.need, need.how, "Need: %+v", c)
		assert.Equal(t, c.want, want.how, "Want: %+v", c)
	}
}
