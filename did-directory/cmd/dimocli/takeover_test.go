package main

import (
	"io"
	"os"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
)

// Who took a car over with a key file of their own puts both files where custody-proof
// says, and grant and delete know the car.
func TestTakenOverWithAKeyFile(t *testing.T) {
	w := newRelayWorld(t)
	car, app, dir := w.car(), w.car(), t.TempDir()
	keyFile, openingFile := dir+"/new.key", dir+"/new.opening"
	r, err := makeCustodyProof(t.Context(), w.f.Directory, custodyRequest{Car: car, To: w.f.Controller, KeyFile: keyFile, Generate: true, OpeningFile: openingFile})
	require.NoError(t, err)
	require.NoError(t, executeTransfer(t.Context(), w.f.Directory, &turnkeyFlags{}, transferArgs{Car: car, To: w.f.Controller, NewKey: r.Key, Proof: r.Proof, Commitment: r.Commitment}, io.Discard))
	share := func() error { return w.f.shareAll(t.Context(), app, []string{car}, []string{"telemetry:read"}, yes) }
	assert.Error(t, share())
	assert.Contains(t, w.out.String(), openingFilePath(car))

	copies := regexp.MustCompile(`  cp "(.*)" "(.*)"\n`).FindAllStringSubmatch(afterTakeover(car, keyFile, openingFile), -1)
	require.Len(t, copies, 2)
	for _, c := range copies {
		b, err := os.ReadFile(c[1])
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(c[2], b, 0o600))
	}
	require.NoError(t, share(), w.out.String())
	_, err = w.delete(control.DeleteModeHard, yes, car)
	require.NoError(t, err)

	assert.Contains(t, afterTakeover(car, keyFile, ""), "whoever made it has it")
	assert.NotContains(t, afterTakeover(car, keyFilePath(car), openingFile), keyFilePath(car))
}
