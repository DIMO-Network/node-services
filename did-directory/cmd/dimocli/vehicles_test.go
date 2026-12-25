package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
)

// car makes a vehicle of the world's controller, its keys in the keystore.
func (w *relayWorld) car() string {
	w.t.Helper()
	signer, err := newFileSignerNew()
	require.NoError(w.t, err)
	d, err := executeCreate(w.t.Context(), w.f.Directory, createOptions{Services: map[string]did.Service{}, Controller: w.f.Controller}, signer, io.Discard)
	require.NoError(w.t, err)
	return d
}

// sell hands car to a new era of the world's controller, whose opening and key
// take the place of the old ones.
func (w *relayWorld) sell(car string, erasable bool) {
	w.t.Helper()
	head, ops, err := history(w.t.Context(), w.f.Directory, car)
	require.NoError(w.t, err)
	old, err := loadSigner(context.Background(), nil, car)
	require.NoError(w.t, err)
	next, err := newFileSignerNew()
	require.NoError(w.t, err)
	cur := did.ResolveControlState(car, ops).Current()
	opening, commitment, err := newCommitment(w.f.Controller, cur.Number+1, false)
	require.NoError(w.t, err)
	services, _ := transferServices(nil, erasable)
	at := effectiveAfter(cur.Start, time.Now())
	op, err := signOpWith(w.t.Context(), old, &did.UnsignedOperation{Type: did.OpTypeTransfer, RotationKeys: []string{next.DIDKey()},
		VerificationMethods: map[string]string{}, Services: services, ControlCommitment: &commitment, EffectiveAt: &at, Prev: &head})
	require.NoError(w.t, err)
	_, err = w.f.Directory.Submit(w.t.Context(), car, op)
	require.NoError(w.t, err)
	require.NoError(w.t, saveSigner(car, next))
	require.NoError(w.t, SaveOpening(car, opening))
}

func (w *relayWorld) stateOf(car string) *control.State {
	w.t.Helper()
	_, ops, err := history(w.t.Context(), w.f.Directory, car)
	require.NoError(w.t, err)
	return did.ResolveControlState(car, ops)
}

func (w *relayWorld) delete(mode string, confirm func(string) bool, cars ...string) (string, error) {
	var out bytes.Buffer
	err := deleteAll(w.t.Context(), w.f.Directory, cars, mode, confirm, &out)
	return out.String(), err
}

func TestDelete(t *testing.T) {
	w := newRelayWorld(t)
	gone, kept, other := w.car(), w.car(), w.car()

	// Nothing happens before the person says yes, and what will is said first.
	asked := ""
	out, err := w.delete(control.DeleteModeHard, func(q string) bool { asked = q; return false }, gone)
	assert.ErrorContains(t, err, "nothing was changed")
	assert.Equal(t, "Erase what the nodes have of 1 vehicle?", asked)
	for _, said := range []string{"can't be undone", "within seconds", "within 15 minutes", "within about 3 days", "within 11 days", "keeps its own history",
		"What DIMO itself has of these vehicles, in the DIMO app and its APIs, isn't touched by this."} {
		assert.Contains(t, out, said)
	}
	assert.NotContains(t, out, "sale")
	assert.False(t, w.stateOf(gone).Deactivated)

	out, err = w.delete(control.DeleteModeHard, yes, gone)
	require.NoError(t, err)
	assert.Contains(t, out, gone+" deleted, and its data is being erased")
	assert.NotContains(t, out, "Deleted already")
	assert.NotContains(t, out, "Can't be deleted")
	st := w.stateOf(gone)
	assert.True(t, st.HardDeleted, "what a node goes by")
	assert.Nil(t, st.HardDeletedFrom, "all of it")

	out, err = w.delete(control.DeleteModeSoft, func(q string) bool { asked = q; return true }, kept)
	require.NoError(t, err)
	assert.Equal(t, "Delete, with the history kept, 1 vehicle?", asked)
	assert.Contains(t, out, "nothing is erased")
	assert.Contains(t, out, "What DIMO itself has of these vehicles, in the DIMO app and its APIs, isn't touched by this.")
	assert.NotContains(t, out, "15 minutes")
	assert.True(t, w.stateOf(kept).Deactivated)
	assert.False(t, w.stateOf(kept).HardDeleted)

	// Again, with one more: what is done is done, and what can't be isn't said to be.
	out, err = w.delete(control.DeleteModeHard, yes, gone, kept, other)
	assert.ErrorContains(t, err, "1 of 3 vehicles failed")
	assert.Contains(t, out, "Deleted already: 1 vehicle.\n")
	assert.Contains(t, out, "Can't be deleted now: 1 vehicle. You see below why.\n")
	assert.Contains(t, out, gone+" deleted already")
	assert.Contains(t, out, kept+" FAILED: it was deleted with its history kept")
	assert.Contains(t, out, other+" deleted, and")
	// Nothing is left to do, so nothing is asked.
	_, err = w.delete(control.DeleteModeHard, func(string) bool { t.Error("asked"); return false }, gone, other)
	require.NoError(t, err)
}

// What a hard delete reaches is what the directory's own rules say, and the
// person hears about it before.
func TestDelete_EarlierOwners(t *testing.T) {
	w := newRelayWorld(t)
	with, without := w.car(), w.car()
	w.sell(with, true)
	w.sell(without, false)
	out, err := w.delete(control.DeleteModeHard, yes, with, without)
	require.NoError(t, err)
	assert.Contains(t, out, "1 vehicle: the owner before you agreed that you may erase")
	assert.Contains(t, out, "1 vehicle: what is from before a sale to you isn't yours to erase")
	assert.True(t, w.stateOf(with).EraHardDeleted(0))
	assert.False(t, w.stateOf(without).EraHardDeleted(0))
	assert.True(t, w.stateOf(without).EraHardDeleted(1))
}

func TestDelete_Refuses(t *testing.T) {
	w := newRelayWorld(t)
	sold, away := w.car(), w.car()
	old, err := loadSigner(context.Background(), nil, sold)
	require.NoError(t, err)
	w.sell(sold, false)
	require.NoError(t, saveSigner(sold, old)) // the seller's keystore
	require.NoError(t, os.Remove(keyFilePath(away)))
	never := func(string) bool { t.Error("asked"); return true }
	for d, want := range map[string]string{
		w.f.Controller:                      "it is no vehicle", // an account, never deleted here
		sold:                                "no longer its custody key",
		away:                                "its custody key",
		"did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa": "directory",
	} {
		out, err := w.delete(control.DeleteModeHard, never, d)
		assert.Error(t, err)
		assert.Contains(t, out, d+" FAILED: ")
		assert.Contains(t, out, want)
	}
	assert.False(t, w.stateOf(sold).Deactivated)
	assert.False(t, headOf(t, w.dir, w.f.Controller).IsTombstone())
	// The choice is forced: neither flag, and both, do nothing.
	car := w.car()
	for _, flags := range [][]string{{}, {"-erase", "-keep-history"}} {
		err := runDelete(append([]string{"-server", w.f.Directory.BaseURL(), "-vehicles", car, "-yes"}, flags...))
		assert.ErrorContains(t, err, "one of -erase and -keep-history")
	}
	assert.False(t, w.stateOf(car).Deactivated)
}

// A deleted vehicle that is connected again starts under a new DID.
func TestRelayConnect_AfterDelete(t *testing.T) {
	w := newRelayWorld(t)
	require.NoError(t, w.connect("1", "2"))
	first := w.f.book["1"].DID
	_, err := w.delete(control.DeleteModeHard, yes, first, w.f.book["2"].DID)
	require.NoError(t, err)
	w.again()
	require.NoError(t, w.connect("1"))
	assert.NotEqual(t, first, w.f.book["1"].DID)
	assert.Equal(t, w.f.book["1"].DID, w.links["1"])
	require.NoError(t, w.f.disconnectAll(t.Context(), []string{"2"}))
}

// The grants made with grant, as the org host has them.
func (w *relayWorld) grantOver(to, car string) *delegation.Record {
	w.t.Helper()
	key := "network.dimo.delegation/" + shareKey(to, car)
	if w.records[key] == nil || w.revoked[key] {
		return nil
	}
	rec, _, _, err := odrl.Unmarshal(w.records[key])
	require.NoError(w.t, err)
	return rec
}

func TestGrantAndRevoke(t *testing.T) {
	w := newRelayWorld(t)
	app, a, b := w.car(), w.car(), w.car() // any DID that is in the directory will do for the app
	asked := ""
	no := func(q string) bool { asked = q; return false }
	assert.ErrorContains(t, w.f.shareAll(t.Context(), app, []string{a, b}, []string{"telemetry:read"}, no), "nothing was changed")
	assert.Equal(t, "Grant this over 2 vehicles?", asked)
	assert.Contains(t, w.out.String(), app+" may then do this")
	assert.Contains(t, w.out.String(), "telemetry:read ")
	assert.NotContains(t, w.out.String(), "telemetry:write")
	assert.Empty(t, w.took())

	require.NoError(t, w.f.shareAll(t.Context(), app, []string{a, b}, []string{"events:read", "telemetry:read"}, yes))
	assert.Equal(t, []string{"org PUT network.dimo.org.vehicleControl", "org PUT network.dimo.delegation", "org PUT network.dimo.org.vehicleControl", "org PUT network.dimo.delegation"}, w.took())
	rec := w.grantOver(app, a)
	require.NotNil(t, rec)
	assert.Equal(t, []string{"events:read", "telemetry:read"}, rec.Abilities)
	assert.Equal(t, w.f.Controller, rec.From)
	assert.Equal(t, delegation.Covers{Vehicle: a}, rec.Covers)
	assert.Equal(t, delegation.RedelegateNone, rec.Redelegate.Mode)
	assert.Contains(t, w.out.String(), "at://"+w.f.Controller+"/network.dimo.delegation/"+shareKey(app, a))

	// The same again changes nothing; another set takes its place and says of what.
	w.out.Reset()
	require.NoError(t, w.f.shareAll(t.Context(), app, []string{a}, []string{"events:read", "telemetry:read"}, yes))
	assert.Contains(t, w.out.String(), "granted already")
	assert.Empty(t, w.took())
	require.NoError(t, w.f.shareAll(t.Context(), app, []string{a}, []string{"telemetry:write"}, yes))
	assert.Contains(t, w.out.String(), "granted, in place of events:read, telemetry:read")
	assert.Equal(t, []string{"telemetry:write"}, w.grantOver(app, a).Abilities)

	// revoke takes back what other programs granted too, and nothing of anybody else.
	key := "network.dimo.delegation/3kother"
	body, err := odrl.Marshal(&delegation.Record{Type: delegation.TypeDelegation, From: w.f.Controller, To: app, Covers: delegation.Covers{Vehicle: a},
		Abilities: []string{"location:precise"}, CreatedAt: time.Now()}, "")
	require.NoError(t, err)
	w.records[key] = body
	tag, err := odrl.Marshal(&delegation.Record{Type: delegation.TypeDelegation, From: w.f.Controller, To: app, Covers: delegation.Covers{Tag: "at://" + w.f.Controller + "/network.dimo.org.tag/vans"},
		Abilities: []string{"location:precise"}, CreatedAt: time.Now()}, "")
	require.NoError(t, err)
	w.records["network.dimo.delegation/3ktag"] = tag
	require.NoError(t, w.f.shareAll(t.Context(), b, []string{a}, []string{"telemetry:read"}, yes))
	w.took()
	w.again()
	assert.ErrorContains(t, w.f.unshareAll(t.Context(), app, []string{a}, no), "nothing was changed")
	assert.Empty(t, w.took())
	require.NoError(t, w.f.unshareAll(t.Context(), app, []string{a}, yes))
	assert.Contains(t, w.out.String(), a+" revoked: location:precise, telemetry:write")
	assert.Contains(t, w.out.String(), "Warning: it also has 1 grants")
	assert.Nil(t, w.grantOver(app, a))
	assert.True(t, w.revoked[key])
	assert.NotNil(t, w.grantOver(app, b), "the other vehicle")
	assert.NotNil(t, w.grantOver(b, a), "somebody else")
	w.took()
	require.NoError(t, w.f.unshareAll(t.Context(), app, []string{a}, yes))
	assert.Contains(t, w.out.String(), "nothing to revoke")
	assert.Empty(t, w.took())
	require.NoError(t, w.f.shareAll(t.Context(), app, []string{a}, []string{"telemetry:read"}, yes))
	assert.NotNil(t, w.grantOver(app, a), "and granted again")
}

// After revoke-since, or once a car is bought back, the same controller has it in a
// new era, whose opening is in the keystore. The org host's is of the era before, and
// so are the grants, which count for nothing when they were made in the time that was
// revoked.
func TestNewEra(t *testing.T) {
	w := newRelayWorld(t)
	require.NoError(t, w.connect("1"))
	app, car := w.car(), w.f.book["1"].DID
	read := []string{"telemetry:read"}
	require.NoError(t, w.f.shareAll(t.Context(), app, []string{car}, read, yes))
	aged := func(key string) { // as if made an hour ago
		rec, _, _, err := odrl.Unmarshal(w.records[key])
		require.NoError(t, err)
		rec.CreatedAt = rec.CreatedAt.Add(-time.Hour)
		body, err := odrl.Marshal(rec, "")
		require.NoError(t, err)
		w.records[key] = body
	}
	relayKey := "network.dimo.delegation/" + grantKey(testRelayDID, car)
	aged(relayKey)
	aged("network.dimo.delegation/" + shareKey(app, car))
	w.sell(car, false)
	w.took()
	w.again()
	require.NoError(t, w.f.shareAll(t.Context(), app, []string{car}, read, yes), w.out.String())
	assert.Equal(t, []string{"org PUT network.dimo.org.vehicleControl", "org PUT network.dimo.delegation"}, w.took())
	assert.Contains(t, w.out.String(), car+" granted: at://")
	require.NoError(t, w.connect("1"), w.out.String())
	assert.Equal(t, []string{"org PUT network.dimo.delegation", "relay PUT 1"}, w.took())
	rec, _, _, err := odrl.Unmarshal(w.records[relayKey])
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), rec.CreatedAt, time.Minute)
	assert.Equal(t, []string{relayAbility}, rec.Abilities)

	// A car that was sold: the keystore's opening is as old as the org host's, or gone.
	other, err := control.NewSalt()
	require.NoError(t, err)
	opening, err := LoadOpening(car)
	require.NoError(t, err)
	w.sell(car, false)
	opening.Salt = other
	require.NoError(t, SaveOpening(car, *opening))
	assert.Error(t, w.f.shareAll(t.Context(), app, []string{car}, read, yes))
	assert.Contains(t, w.out.String(), "FAILED: "+w.f.Controller+" doesn't control it now")
	w.out.Reset()
	require.NoError(t, os.Remove(openingFilePath(car)))
	assert.Error(t, w.f.shareAll(t.Context(), app, []string{car}, read, yes))
	assert.Contains(t, w.out.String(), "FAILED: "+w.f.Controller+" doesn't control it now")
	assert.Empty(t, w.took())
}

// A vehicle whose DID was sold with it, and that was bought back without: connect
// can't tell that from a lost opening, so it says what to do.
func TestConnect_DIDWasSold(t *testing.T) {
	w := newRelayWorld(t)
	require.NoError(t, w.connect("1"))
	car := w.f.book["1"].DID
	w.sell(car, false)
	require.NoError(t, os.Remove(openingFilePath(car)))
	assert.Error(t, w.connect("1"))
	assert.Contains(t, w.out.String(), "If its DID was sold with the vehicle, run disconnect for it, whatever that answers, take 1 out of "+vehicleBookPath(w.f.Controller)+", and connect again: the vehicle gets a new DID")
	assert.Equal(t, car, w.f.book["1"].DID)

	w.out.Reset()
	assert.Error(t, w.f.shareAll(t.Context(), w.car(), []string{car}, []string{"telemetry:read"}, yes))
	assert.Contains(t, w.out.String(), "doesn't control it now")
	assert.NotContains(t, w.out.String(), "sold with", "it helps with connect only")

	_ = w.f.disconnectAll(t.Context(), []string{"1"})
	delete(w.f.book, "1")
	require.NoError(t, w.f.book.save(w.f.Controller))
	w.out.Reset()
	require.NoError(t, w.connect("1"), w.out.String())
	assert.NotEqual(t, car, w.f.book["1"].DID)
}

// A record that dimocli can't read is no grant to go by: grant replaces its own, and
// revoke says that there is one it leaves.
func TestGrantAndRevoke_UnreadableRecords(t *testing.T) {
	w := newRelayWorld(t)
	require.NoError(t, w.connect("1"))
	app, car := w.car(), w.f.book["1"].DID
	own := "network.dimo.delegation/" + shareKey(app, car)
	relayKey := "network.dimo.delegation/" + grantKey(testRelayDID, car)
	w.records[own], w.records[relayKey] = []byte(`{"later":"format"}`), []byte(`{"later":"format"}`)
	require.NoError(t, w.f.shareAll(t.Context(), app, []string{car}, []string{"telemetry:read"}, yes))
	assert.Equal(t, []string{"telemetry:read"}, w.grantOver(app, car).Abilities)
	require.NoError(t, w.connect("1"))
	_, _, _, err := odrl.Unmarshal(w.records[relayKey])
	assert.NoError(t, err)

	w.records["network.dimo.delegation/3kother"] = []byte(`{"later":"format","assignee":"` + app + `"}`)
	w.records["network.dimo.delegation/3kelse"] = []byte(`{"later":"format"}`)
	w.out.Reset()
	require.NoError(t, w.f.unshareAll(t.Context(), app, []string{car}, yes))
	assert.Contains(t, w.out.String(), "Warning: it also has 1 grants")
	assert.Nil(t, w.grantOver(app, car))
	assert.False(t, w.revoked["network.dimo.delegation/3kother"])
}

// A grant that would allow nothing is refused, not written.
func TestGrant_Refuses(t *testing.T) {
	w := newRelayWorld(t)
	app, deleted, foreign := w.car(), w.car(), w.car()
	_, err := w.delete(control.DeleteModeSoft, yes, deleted)
	require.NoError(t, err)
	opening, err := LoadOpening(foreign)
	require.NoError(t, err)
	opening.Salt, err = control.NewSalt()
	require.NoError(t, err)
	require.NoError(t, SaveOpening(foreign, *opening)) // as after a sale: it opens another era
	assert.Error(t, w.f.shareAll(t.Context(), app, []string{deleted, foreign, w.f.Controller}, []string{"telemetry:read"}, yes))
	out := w.out.String()
	assert.Contains(t, out, deleted+" FAILED: it is deleted already")
	assert.Contains(t, out, foreign+" FAILED: "+w.f.Controller+" doesn't control it now")
	assert.Contains(t, out, w.f.Controller+" FAILED: it is no vehicle")
	assert.ErrorContains(t, w.f.shareAll(t.Context(), w.f.Controller, []string{app}, []string{"telemetry:read"}, yes), "controller")
	assert.Empty(t, w.took())
}

func TestParseAbilities(t *testing.T) {
	got, err := parseAbilities("telemetry:write, telemetry:read,telemetry:read")
	require.NoError(t, err)
	assert.Equal(t, []string{"telemetry:read", "telemetry:write"}, got)
	for _, bad := range []string{"", ",", "telemetry:raed", "documents:write", "command:unlock", "org:admin", "telemetry:read,x"} {
		_, err := parseAbilities(bad)
		assert.ErrorContains(t, err, "location:precise", bad)
	}
}

func TestVehicleDIDs(t *testing.T) {
	a, b := "did:dimo:"+strings.Repeat("a", 24), "did:dimo:"+strings.Repeat("b", 24)
	file := func(s string) string {
		p := filepath.Join(t.TempDir(), "cars")
		require.NoError(t, os.WriteFile(p, []byte(s), 0o600))
		return p
	}
	for in, want := range map[string][]string{
		a: {a}, a + "," + b + "," + a: {a, b}, file("\ufeffvehicle_did,name\n" + a + ",van\n\n# old\n" + b + "\n"): {a, b}, file(b): {b},
	} {
		got, err := vehicleDIDs(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got)
	}
	// The list that relay connect keeps, by token id.
	got, err := vehicleDIDs(file(`{"10":{"did":"` + a + `"},"9":{"did":"` + b + `","address":"https://nodes.acme.com"}}`))
	require.NoError(t, err)
	assert.Equal(t, []string{b, a}, got)
	for _, bad := range []string{"{}", `{"1":{}}`, `{"1":{"did":"x"}}`, `{"1":{"did":"` + a, `{"did":"` + a + `","privateKeyBase64":"s3cret"}`} {
		_, err := vehicleDIDs(file(bad))
		require.Error(t, err, bad)
		assert.NotContains(t, err.Error(), "s3cret")
	}
	for _, bad := range []string{"", "nofile", a + ",x", file(""), file("vehicle_did\n"), file(a + "\n12\n")} {
		_, err := vehicleDIDs(bad)
		assert.Error(t, err, bad)
	}
}
