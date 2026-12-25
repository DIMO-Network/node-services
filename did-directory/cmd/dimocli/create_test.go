package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
)

// The key and the opening are on the disk when the directory hears of the DID, and stay
// when its answer is lost.
func TestCreate_StoresTheKeyFirst(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		posts++
		car := strings.TrimPrefix(r.URL.Path, "/")
		signer, err := loadSigner(context.Background(), nil, car)
		if assert.NoError(t, err) {
			b, _ := io.ReadAll(r.Body)
			assert.Contains(t, string(b), signer.DIDKey())
		}
		_, err = LoadOpening(car)
		assert.NoError(t, err)
		panic(http.ErrAbortHandler) // the answer is lost
	}))
	t.Cleanup(srv.Close)
	create := func() error {
		signer, err := newFileSignerNew()
		require.NoError(t, err)
		_, err = executeCreate(t.Context(), client.New(srv.URL), createOptions{Services: map[string]did.Service{}, Controller: testRelayDID}, signer, io.Discard)
		return err
	}
	err := create()
	assert.ErrorContains(t, err, "may have been created all the same")
	car := regexp.MustCompile(`did:dimo:[a-z0-9]+ may`).FindString(err.Error())
	_, err = loadSigner(context.Background(), nil, strings.TrimSuffix(car, " may"))
	assert.NoError(t, err)
	assert.Equal(t, 1, posts)

	// What can't be stored isn't made.
	require.NoError(t, os.RemoveAll(keystoreDir()))
	require.NoError(t, os.WriteFile(keystoreDir(), nil, 0o600))
	assert.ErrorContains(t, create(), "nothing was created")
	assert.Equal(t, 1, posts)
}
