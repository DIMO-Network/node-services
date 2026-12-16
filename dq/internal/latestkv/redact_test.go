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
}
