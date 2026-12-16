package main

import (
	"net/http"
	"testing"
)

// ReadHeaderTimeout alone leaves the body unbounded; every timeout must be set.
func TestNewPublicServer_Timeouts(t *testing.T) {
	s := newPublicServer(":0", http.NotFoundHandler())
	for name, d := range map[string]int64{
		"ReadHeaderTimeout": int64(s.ReadHeaderTimeout),
		"ReadTimeout":       int64(s.ReadTimeout),
		"WriteTimeout":      int64(s.WriteTimeout),
		"IdleTimeout":       int64(s.IdleTimeout),
	} {
		if d <= 0 {
			t.Errorf("%s is not set", name)
		}
	}
	if s.MaxHeaderBytes <= 0 || s.MaxHeaderBytes > 1<<20 {
		t.Errorf("MaxHeaderBytes = %d, want a cap at or under 1 MiB", s.MaxHeaderBytes)
	}
}
