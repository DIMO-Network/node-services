package latestkv

import (
	"strings"
	"testing"
)

func TestRedactURL(t *testing.T) {
	got := redactURL("nats://dq:s3cret@nats-node0:4222")
	if strings.Contains(got, "s3cret") || !strings.Contains(got, "dq:") || !strings.Contains(got, "nats-node0:4222") {
		t.Fatalf("redactURL = %q", got)
	}
	if got := redactURL("nats://nats-node0:4222"); got != "nats://nats-node0:4222" {
		t.Fatalf("redactURL without userinfo = %q", got)
	}
	// A server list: every entry's password goes.
	got = redactURL("nats://dq:one@n1:4222, nats://dq:two@n2:4222")
	if strings.Contains(got, "one") || strings.Contains(got, "two") || !strings.Contains(got, "n1:4222") || !strings.Contains(got, "n2:4222") {
		t.Fatalf("redactURL list = %q", got)
	}
	// No scheme, odd paths, '@' in the password: the password never survives.
	for _, raw := range []string{"dq:s3cret@h:4222", "nats://dq:s3cret@h:4222/x@y", "nats://dq:s3c@ret@h:4222", "dq:s3cret@h1:4222,nats://dq:s3cret@h2:4222", "dq:s3c://ret@h:4222", "nats://dq:s3c://ret@h:4222"} {
		if got := redactURL(raw); strings.Contains(got, "s3c") {
			t.Fatalf("redactURL(%q) = %q", raw, got)
		}
	}
}
