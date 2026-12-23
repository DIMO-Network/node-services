package relaycert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testHost = "acme.example"

type service struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	Root string `json:"rootCertificate,omitempty"`
}

func TestDiscover(t *testing.T) {
	var body any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body == nil {
			http.Error(w, "nothing here", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	defer srv.Close()
	root := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))

	good := func() []service {
		return []service{
			{"Din", "https://din.acme.example", root},
			{"Din-attest", "https://din-attest.acme.example", ""},
			{"Auth", "https://dauth.acme.example/signin", ""},
			{"CAE", "https://cae.acme.example", root},
			{"DQ", "https://dq.acme.example", ""},
		}
	}
	with := func(i int, s service) []service { l := good(); l[i] = s; return l }

	body = map[string]any{"services": good()}
	n, err := discover(t.Context(), srv.Client(), srv.URL, testHost)
	require.NoError(t, err)
	assert.Equal(t, "https://din.acme.example", n.Din)
	assert.Equal(t, "https://dauth.acme.example", n.Dauth, "the base URL, not /signin")
	assert.Equal(t, "https://cae.acme.example", n.CAE)
	assert.Equal(t, root, n.DinRootPEM)
	want := x509.NewCertPool()
	want.AddCert(srv.Certificate())
	assert.True(t, want.Equal(n.DinRoots))
	assert.True(t, want.Equal(n.CAERoots))

	for name, services := range map[string][]service{
		"din elsewhere":               with(0, service{"Din", "https://din.evil.example", root}),
		"host as a mere suffix":       with(0, service{"Din", "https://dinacme.example", root}),
		"the host itself":             with(0, service{"Din", "https://acme.example", root}),
		"host in the userinfo":        with(0, service{"Din", "https://din.acme.example@evil.example", root}),
		"dauth elsewhere":             with(2, service{"Auth", "https://dauth.evil.example/signin", ""}),
		"an unused service elsewhere": with(4, service{"DQ", "https://dq.evil.example", ""}),
		"http":                        with(2, service{"Auth", "http://dauth.acme.example/signin", ""}),
		"no din root":                 with(0, service{"Din", "https://din.acme.example", ""}),
		"no CAE root":                 with(3, service{"CAE", "https://cae.acme.example", ""}),
		"a root that is not PEM":      with(3, service{"CAE", "https://cae.acme.example", "nope"}),
		"no CAE":                      good()[:3],
		"empty":                       nil,
	} {
		t.Run(name, func(t *testing.T) {
			body = map[string]any{"services": services}
			_, err := discover(t.Context(), srv.Client(), srv.URL, testHost)
			assert.ErrorContains(t, err, "service directory")
		})
	}

	body = nil
	_, err = discover(t.Context(), srv.Client(), srv.URL, testHost)
	assert.ErrorContains(t, err, "404")

	for _, bad := range []string{"", "https://acme.example", "acme.example/x", "acme.example:8443", "u@acme.example", "acme.example#"} {
		_, err := Discover(t.Context(), srv.Client(), bad)
		assert.ErrorContains(t, err, "not a hostname", bad)
	}
}

// TestRenewer runs on synctest's fake clock.
func TestRenewer(t *testing.T) {
	const lifetime = 168 * time.Hour
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var mu sync.Mutex // Run's goroutine and the test share these two
		var calls []time.Duration
		var fail error
		failWith := func(err error) { mu.Lock(); defer mu.Unlock(); fail = err }
		tries := func() []time.Duration { mu.Lock(); defer mu.Unlock(); return slices.Clone(calls) }
		r := &Renewer{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Enrol: func(context.Context) (*tls.Certificate, error) {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, time.Since(start))
			if fail != nil {
				return nil, fail
			}
			return &tls.Certificate{Certificate: [][]byte{{byte(len(calls))}},
				Leaf: &x509.Certificate{NotBefore: time.Now(), NotAfter: time.Now().Add(lifetime)}}, nil
		}}
		_, err := r.GetClientCertificate(nil)
		assert.Error(t, err, "nothing to present before Start")
		assert.True(t, r.NotAfter().IsZero())
		assert.Error(t, r.Run(t.Context()), "Run needs Start")

		require.NoError(t, r.Start(t.Context()))
		first, err := r.GetClientCertificate(nil)
		require.NoError(t, err)
		assert.Equal(t, start.Add(lifetime), r.NotAfter())

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()

		time.Sleep(lifetime/3 - time.Second)
		synctest.Wait()
		assert.Len(t, tries(), 1, "no renewal in the first third")

		failWith(errors.New("dauth is down"))
		time.Sleep(10*time.Minute + 2*time.Second)
		synctest.Wait()
		require.Len(t, tries(), 2, "renews at a third")
		cur, _ := r.GetClientCertificate(nil)
		assert.Same(t, first, cur, "a failure keeps the old certificate")

		time.Sleep(time.Hour - 11*time.Minute)
		synctest.Wait()
		assert.Len(t, tries(), 2, "not before an hour")
		failWith(nil)
		time.Sleep(21 * time.Minute)
		synctest.Wait()
		require.Len(t, tries(), 3, "tries again after an hour")
		assert.GreaterOrEqual(t, tries()[2]-tries()[1], time.Hour)
		cur, _ = r.GetClientCertificate(nil)
		assert.NotSame(t, first, cur)
		assert.Equal(t, start.Add(tries()[2]+lifetime), r.NotAfter())

		time.Sleep(lifetime/3 - time.Hour)
		synctest.Wait()
		assert.Len(t, tries(), 3, "the new certificate has its own first third")

		cancel()
		assert.ErrorIs(t, <-done, context.Canceled)
	})
}

// An enrolment that never answers must not stop renewal for good.
func TestRenewer_HungEnrolment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		r := &Renewer{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Enrol: func(ctx context.Context) (*tls.Certificate, error) {
			if calls.Add(1) == 2 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return &tls.Certificate{Leaf: &x509.Certificate{NotBefore: time.Now(), NotAfter: time.Now().Add(168 * time.Hour)}}, nil
		}}
		require.NoError(t, r.Start(t.Context()))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { _ = r.Run(ctx) }()
		time.Sleep(58 * time.Hour)
		synctest.Wait()
		assert.EqualValues(t, 3, calls.Load())
	})
}
