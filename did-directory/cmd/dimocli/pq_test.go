package main

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui/signuitest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKeygenNeverOverwritesOrPrintsTheSeed(t *testing.T) {
	r := newRig(t)
	for alg, params := range map[string]mldsa.Parameters{didkey.AlgMLDSA65: mldsa.MLDSA65(), didkey.AlgMLDSA87: mldsa.MLDSA87()} {
		path := r.path(alg + ".json")
		res := r.ok("pq", "keygen", "--alg", alg, "--out", path)
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

		// The file makes the key that was printed, from the seed alone.
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var entry KeyEntry
		require.NoError(t, json.Unmarshal(raw, &entry))
		assert.Equal(t, alg, entry.Curve)
		seed, err := base64.StdEncoding.DecodeString(entry.PrivateKeyBase64)
		require.NoError(t, err)
		require.Len(t, seed, 32)
		key, err := mldsa.NewPrivateKey(params, seed)
		require.NoError(t, err)
		s, err := didkey.NewMLDSASigner(key)
		require.NoError(t, err)
		assert.Equal(t, s.DIDKey()+"\n", res.stdout)
		shows(t, res.stderr, signui.Fingerprint(s.DIDKey()))
		shows(t, res.stderr, "only copy")

		r.secrets = append(r.secrets, seed)
		for _, form := range []string{entry.PrivateKeyBase64, base64.RawURLEncoding.EncodeToString(seed)} {
			assert.NotContains(t, res.stdout+res.stderr, form)
		}
		r.refused([]string{"pq", "keygen", "--alg", alg, "--out", path}, path+" exists")
		again, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, string(raw), string(again))
	}

	// Nor does it write through a link, to a file or to nothing.
	require.NoError(t, os.Symlink(r.path("elsewhere"), r.path("link")))
	r.refused([]string{"pq", "keygen", "--out", r.path("link")}, "exists")
	assert.NoFileExists(t, r.path("elsewhere"))

	r.refused([]string{"pq", "keygen", "--alg", "ML-DSA-44", "--out", r.path("44")}, "ML-DSA-65 or ML-DSA-87")
	r.refused([]string{"pq", "keygen"}, "--out is required")
}

// A key file whose seed was damaged makes another key, which nobody has on their DID.
func TestADamagedKeyFileIsRefused(t *testing.T) {
	r := newRig(t)
	path := r.pqFile(1)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	seed := base64.StdEncoding.EncodeToString(slices.Repeat([]byte{1}, 32))
	require.Contains(t, string(raw), seed)
	damaged := r.file("damaged.json", strings.Replace(string(raw), seed, base64.StdEncoding.EncodeToString(slices.Repeat([]byte{2}, 32)), 1))
	r.refused([]string{"pq", "prove", "--nonce", strings.Repeat("A", 43), "--key-file", damaged}, "damaged")
	short := r.file("short.json", strings.Replace(string(raw), seed, base64.StdEncoding.EncodeToString([]byte("short")), 1))
	r.refused([]string{"pq", "prove", "--nonce", strings.Repeat("A", 43), "--key-file", short}, "not an ML-DSA-65 seed")

	require.NoError(t, os.Chmod(path, 0o644))
	r.refused([]string{"pq", "prove", "--nonce", strings.Repeat("A", 43), "--key-file", path}, "accessible by group or others")
}

// readOpenings reads an openings file as somebody does who has nothing else left.
func (r *rig) readOpenings(path string) *openingsFile {
	r.t.Helper()
	info, err := os.Stat(path)
	require.NoError(r.t, err)
	assert.Equal(r.t, os.FileMode(0o600), info.Mode().Perm())
	raw, err := os.ReadFile(path)
	require.NoError(r.t, err)
	var f openingsFile
	require.NoError(r.t, json.Unmarshal(raw, &f))
	return &f
}

// A person commits, the sunset passes, and the key they committed to takes the DID over.
func TestLifeOfAPerson(t *testing.T) {
	r := newRig(t)
	wallet, bare := walletOf(t, 0x11), pqKey(t, 0x02)
	d := r.person(wallet)
	assert.Equal(t, did.StateClassical, r.state(d))

	res := r.ok("pq", "commit", d, "--key-file", r.pqFile(0x01), "--key", bare.DIDKey(), "--openings", r.path("openings.json"), "--yes")
	assert.Equal(t, did.StateCommitted, r.state(d))
	shows(t, res.stderr, "C (classical) -> K (committed)")
	shows(t, res.stderr, "NOT CHECKED: that anybody has the private half of these keys")
	shows(t, res.stderr, signui.Fingerprint(bare.DIDKey()))

	f := r.readOpenings(r.path("openings.json"))
	assert.Equal(t, d, f.DID)
	assert.Equal(t, did.NetworkProd, f.Network)
	require.Len(t, f.Openings, 2)
	commits := r.head(d).Operation.PQCommits
	require.Len(t, commits, 2)
	for _, o := range f.Openings {
		assert.True(t, pqcommit.Opens(commits, o.Key, o.Salt))
		// A salt is as secret as its commitment is meant to be.
		assert.NotContains(t, res.stdout+res.stderr, o.Salt)
	}
	first := f.Openings[slices.IndexFunc(f.Openings, func(o pqOpening) bool { return o.Key == pqKey(t, 0x01).DIDKey() })]
	other := f.Openings[slices.IndexFunc(f.Openings, func(o pqOpening) bool { return o.Key == bare.DIDKey() })]
	require.NotNil(t, first.SeedIndex)
	assert.Zero(t, *first.SeedIndex)
	salt, err := pqcommit.DeriveSalt(slices.Repeat([]byte{0x01}, 32), 0)
	require.NoError(t, err)
	assert.Equal(t, salt, first.Salt)
	assert.Nil(t, other.SeedIndex, "nothing to derive a salt from")

	// Not before the sunset, and it says why not.
	reveal := []string{"pq", "reveal", d, "--key-file", r.pqFile(0x01), "--yes"}
	assert.ErrorIs(t, r.refused(reveal, "none is set").err, did.ErrRevealBeforeSunset)
	at := r.sunsetIn(time.Hour)
	assert.ErrorIs(t, r.refused(reveal, "which is at "+at).err, did.ErrRevealBeforeSunset)

	r.wait(time.Hour)
	r.refused([]string{"pq", "commit", d, "--key-file", r.pqFile(0x03), "--openings", r.path("late.json"), "--yes"}, "dimocli pq reveal "+d)
	assert.NoFileExists(t, r.path("late.json"))
	r.refused([]string{"pq", "reveal", d, "--key-file", r.pqFile(0x03), "--yes"}, "neither is any of them made with this key")

	res = r.ok(reveal...)
	shows(t, res.stderr, "K (committed) -> L (locked)")
	shows(t, res.stderr, "one rotation key is left")
	shows(t, res.stdout, "L (locked)")
	head := r.head(d).Operation
	assert.Equal(t, did.StateLocked, did.StateOf(&head))
	assert.Equal(t, []string{pqKey(t, 0x01).DIDKey()}, head.RotationKeys)
	assert.Equal(t, map[string]string{"signing": wallet.DIDKey()}, head.VerificationMethods, "the rest stays")
}

// A key in KMS has no salts of its own: they are in the openings file, or typed.
func TestRevealWithAKeyInKMS(t *testing.T) {
	for _, how := range []string{"--openings", "--salt"} {
		t.Run(how, func(t *testing.T) {
			r := newRig(t)
			ref := r.kmsKey(0x05)
			d := r.person(walletOf(t, 0x11))
			res := r.ok("pq", "commit", d, "--kms-key", ref, "--openings", r.path("openings.json"), "--yes")
			showsNot(t, res.stderr, "NOT CHECKED", "the key has signed a nonce")
			f := r.readOpenings(r.path("openings.json"))
			require.Len(t, f.Openings, 1)
			assert.Nil(t, f.Openings[0].SeedIndex)

			another := r.person(walletOf(t, 0x12))
			r.sunsetIn(time.Second)
			r.wait(time.Minute)
			args := []string{"pq", "reveal", d, "--kms-key", ref, "--yes", "--rotation-key", pqKey(t, 6).DIDKey(), "--rotation-key", pqKey(t, 7).DIDKey()}
			r.refused(args, "give the openings file")
			other := *f
			other.DID = another
			r.refused(append(slices.Clone(args), "--openings", r.file("other.json", other)), "is for \""+other.DID)
			gone := *f
			gone.Openings = nil
			r.refused(append(slices.Clone(args), "--openings", r.file("gone.json", gone)), "one for this key that the DID still carries")

			value := r.path("openings.json")
			if how == "--salt" {
				value = f.Openings[0].Salt
			}
			res = r.ok(append(args, how, value)...)
			assert.Equal(t, did.StateLocked, r.state(d))
			assert.Equal(t, []string{pqKey(t, 6).DIDKey(), pqKey(t, 7).DIDKey()}, r.head(d).Operation.RotationKeys)
			shows(t, res.stderr, "NOT CHECKED: that anybody has the private half")
			assert.Contains(t, r.kms.regions, "eu-central-1", "the region of the ARN")
		})
	}
}

// The openings are on the disk when the operation goes out, and stay there when nobody
// knows what became of it.
func TestOpeningsAreWrittenBeforeSubmitting(t *testing.T) {
	r := newRig(t)
	d := r.person(walletOf(t, 0x11))
	path := r.path("openings.json")
	var sent *did.Operation
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method != http.MethodPost {
			return false
		}
		sent = readOp(t, req)
		f := r.readOpenings(path)
		assert.True(t, pqcommit.Opens(sent.PQCommits, f.Openings[0].Key, f.Openings[0].Salt))
		http.Error(w, `{"error":"on fire"}`, http.StatusInternalServerError)
		return true
	})
	args := []string{"pq", "commit", d, "--key-file", r.pqFile(1), "--openings", path, "--yes"}
	res := r.refused(args, "on fire", "They are in "+path)
	require.NotNil(t, sent)
	cid, err := did.ComputeCID(sent)
	require.NoError(t, err)
	shows(t, res.err.Error(), "The operation may be stored all the same")
	shows(t, res.err.Error(), r.url+"/"+d+"/data "+cid, "how to see whether it is")
	r.readOpenings(path)

	// A second run does not write over them.
	r.onRequest(nil)
	r.refused(args, path+" exists")

	// Without a place for them nothing is submitted.
	sent = nil
	r.refused([]string{"pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path("no/such/dir"), "--yes"}, "Nothing was submitted")
	r.refused([]string{"pq", "commit", d, "--key-file", r.pqFile(1)}, "--openings is required")
	assert.Nil(t, sent)
}

func TestCommitDetectsASwap(t *testing.T) {
	r := newRig(t)
	wallet := walletOf(t, 0x11)
	d := r.person(wallet)
	theirs, err := pqcommit.Commit(pqKey(t, 9).DIDKey(), strings.Repeat("A", 43))
	require.NoError(t, err)

	// Whoever stole the wallet key acts between the commit and the look at it.
	thief := func(change func(*did.Operation)) {
		committed := false
		r.onRequest(func(_ http.ResponseWriter, req *http.Request) bool {
			switch {
			case req.Method == http.MethodPost:
				committed = true
			case committed && strings.HasSuffix(req.URL.Path, "/data"):
				r.onRequest(nil)
				op := r.next(d)
				change(op)
				r.submit(wallet, d, op)
			}
			return false
		})
	}
	thief(func(op *did.Operation) { op.PQCommits = []string{theirs} })
	res := r.run("pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path("1.json"), "--yes")
	require.Error(t, res.err)
	for _, want := range []string{"does not carry the commitments", theirs, "your classical key is stolen", "dimocli rotate --did " + d, "dimocli pq lock " + d} {
		assert.Contains(t, res.err.Error(), want)
	}

	// Or takes them away, or changes something else.
	thief(func(op *did.Operation) { op.PQCommits = nil })
	res = r.run("pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path("2.json"), "--yes")
	require.ErrorContains(t, res.err, "does not carry the commitments")
	thief(func(op *did.Operation) { op.AlsoKnownAs = []string{"at://thief"} })
	res = r.run("pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path("3.json"), "--yes")
	require.ErrorContains(t, res.err, "somebody else has changed the DID")
	require.ErrorContains(t, res.err, "still yours")

	// A look that fails says so too.
	committed := false
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		committed = committed || req.Method == http.MethodPost
		if committed && strings.HasSuffix(req.URL.Path, "/data") {
			http.Error(w, "gone away", http.StatusBadGateway)
			return true
		}
		return false
	})
	res = r.run("pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path("4.json"), "--yes")
	require.ErrorContains(t, res.err, "reading it back failed")
}

// A DID is committed only when somebody says so who saw to what, the first time too: that
// one key file links two DIDs is said above the question, and nothing takes it back.
func TestCommitAsksTheFirstTime(t *testing.T) {
	r := newRig(t)
	d := r.person(walletOf(t, 0x11))
	args := []string{"pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path("1.json")}
	const note, question = "Everybody can then see that the two DIDs belong together", "Commit the DID to these keys?"
	shows(t, r.refused(args, "not confirmed").stderr, note)
	assert.NoFileExists(t, r.path("1.json"))

	r.terminal, r.stdin = true, "\n"
	res := r.refused(args, "not confirmed")
	shows(t, res.stderr, question)
	assert.Less(t, strings.Index(res.stderr, "NOTE: the salt"), strings.Index(res.stderr, question))
	assert.NoFileExists(t, r.path("1.json"))
	assert.Equal(t, did.StateClassical, r.state(d))

	r.stdin = "yes\n"
	r.ok(args...)
	assert.Equal(t, did.StateCommitted, r.state(d))

	r.terminal, r.stdin = false, ""
	other := r.person(walletOf(t, 0x12))
	r.ok("pq", "commit", other, "--key-file", r.pqFile(2), "--openings", r.path("2.json"), "--yes")
	assert.Equal(t, did.StateCommitted, r.state(other))
}

// The DID's commitments are replaced only when somebody says so who saw which go, and a
// salt is never used twice.
func TestCommitAsksBeforeItDropsCommitments(t *testing.T) {
	r := newRig(t)
	d := r.person(walletOf(t, 0x11))
	r.ok("pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path("1.json"), "--yes")
	old := r.head(d).Operation.PQCommits

	again := func(name string) []string {
		return []string{"pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path(name)}
	}
	res := r.refused(again("2.json"), "not confirmed")
	shows(t, res.stderr, "removes  "+old[0])
	shows(t, res.stderr, "this drops commitments of the DID, 1 in all")
	r.terminal, r.stdin = true, "y\n"
	r.refused(again("2.json"), "not confirmed")
	assert.NoFileExists(t, r.path("2.json"))

	r.stdin = "yes\n"
	shows(t, r.ok(again("2.json")...).stderr, "Drop the commitments that the DID has, and commit it to these keys?")
	f := r.readOpenings(r.path("2.json"))
	assert.Equal(t, uint32(1), *f.Openings[0].SeedIndex)
	assert.Equal(t, []string{f.Openings[0].Commitment}, r.head(d).Operation.PQCommits)

	// Also when the DID does not carry the one before any more.
	op := r.next(d)
	op.PQCommits = nil
	r.submit(walletOf(t, 0x11), d, op)
	r.ok(again("3.json")...)
	assert.Equal(t, uint32(2), *r.readOpenings(r.path("3.json")).Openings[0].SeedIndex)
}

func TestCommitRefuses(t *testing.T) {
	r := newRig(t)
	d := r.person(walletOf(t, 0x11))
	car, _ := r.car(walletOf(t, 0x21), d)
	commit := func(d string, keys ...string) []string {
		return append([]string{"pq", "commit", d, "--openings", r.path("openings.json"), "--yes"}, keys...)
	}
	assert.ErrorIs(t, r.refused(commit(car, "--key-file", r.pqFile(1)), "is a car", "Commit the controller").err, did.ErrPQCommitOnControlled)
	r.refused(commit(d), "1 to 3 keys, and 0 are given")
	r.refused(commit(d, "--key-file", r.pqFile(1), "--key-file", r.pqFile(2), "--key-file", r.pqFile(3), "--key-file", r.pqFile(4)), "and 4 are given")
	r.refused(commit(d, "--key", walletOf(t, 0x11).DIDKey()), "is a classical key")
	r.refused(commit(d, "--key", "did:key:zNone"), "is no did:key")
	r.refused(commit("did:dimo:"+strings.Repeat("a", 24), "--key-file", r.pqFile(1)), "holds no did:dimo:")
	r.refused(commit("../export", "--key-file", r.pqFile(1)), "is no did:dimo DID")
	r.refused([]string{"pq", "commit", "--openings", r.path("x")}, "takes one DID")

	locked := r.lockedPerson(pqKey(t, 5))
	require.NoError(t, SaveKey(locked, walletOf(t, 0x11).key))
	assert.ErrorIs(t, r.refused(commit(locked, "--key-file", r.pqFile(1)), "is locked").err, did.ErrCommitOnLockedDID)
	assert.NoFileExists(t, r.path("openings.json"))
}

func TestLock(t *testing.T) {
	r := newRig(t)
	wallet := walletOf(t, 0x11)
	d := r.person(wallet)
	r.ok("pq", "commit", d, "--key-file", r.pqFile(3), "--openings", r.path("openings.json"), "--yes")
	bare := pqKey(t, 2)

	r.refused([]string{"pq", "lock", d}, "are required")
	r.refused([]string{"pq", "lock", d, "--key-file", r.pqFile(1), "--yes"}, "say --one-key")
	r.refused([]string{"pq", "lock", d, "--key-file", r.pqFile(1), "--key", pqKey(t, 1).DIDKey(), "--yes"}, "say --one-key") // the same key
	r.refused([]string{"pq", "lock", d, "--key", wallet.DIDKey(), "--one-key", "--yes"}, "is a classical key")

	// Nobody has asked for it yet, and it says what is at stake.
	args := []string{"pq", "lock", d, "--key", bare.DIDKey(), "--kms-key", r.kmsKey(4), "--key", pqKey(t, 4).DIDKey()}
	res := r.refused(args, "not confirmed")
	for _, want := range []string{"K (committed) -> L (locked)", "WARNING: this locks the DID", "No classical key\ncan undo that",
		"this takes a rotation key away from you", "this drops commitments of the DID, 1 in all", "NOT CHECKED: that anybody has the private half",
		"none of the verification methods is a rotation key any more", signui.Fingerprint(bare.DIDKey()), signui.Fingerprint(pqKey(t, 4).DIDKey())} {
		shows(t, res.stderr, want)
	}
	_, unchecked, _ := strings.Cut(res.stderr, "NOT CHECKED")
	unchecked, _, _ = strings.Cut(unchecked, "\n\n")
	assert.NotContains(t, unchecked, signui.Fingerprint(pqKey(t, 4).DIDKey()), "KMS has signed with that one")

	// A key that KMS has, and does not sign with, would lock the DID for good.
	r.kms.signErr = errors.New("AccessDenied")
	r.refused(append(args, "--yes"), "does not sign", "AccessDenied")
	r.kms.signErr = nil

	r.ok(append(args, "--yes")...)
	head := r.head(d).Operation
	assert.Equal(t, did.StateLocked, did.StateOf(&head))
	assert.Equal(t, []string{bare.DIDKey(), pqKey(t, 4).DIDKey()}, head.RotationKeys)
	assert.Empty(t, head.PQCommits)
	assert.Equal(t, wallet.DIDKey(), head.VerificationMethods["signing"])
	r.refused(append(args, "--yes"), "is locked already")

	// One key, when that is what somebody wants.
	one := r.person(walletOf(t, 0x12))
	res = r.ok("pq", "lock", one, "--key-file", r.pqFile(1), "--one-key", "--yes")
	shows(t, res.stderr, "If it is lost, nobody can ever change this DID again")
	assert.Equal(t, did.StateLocked, r.state(one))
}

// Locking a car is worth no more than its controller's lock, which the registry can't
// see: it does not know the controller.
func TestLockACarNeedsALockedController(t *testing.T) {
	r := newRig(t)
	keys := []string{"--key-file", r.pqFile(1), "--key-file", r.pqFile(2), "--yes"}
	lock := func(car string, more ...string) []string {
		return append(append([]string{"pq", "lock", car}, keys...), more...)
	}
	classical := r.person(walletOf(t, 0x11))
	salt := strings.Repeat("A", 43)
	c, err := pqcommit.Commit(pqKey(t, 7).DIDKey(), salt)
	require.NoError(t, err)
	committed := r.person(walletOf(t, 0x12), c)
	locked := r.lockedPerson(pqKey(t, 8))
	gone := r.person(walletOf(t, 0x13))
	prev := r.head(gone).CID
	r.submit(walletOf(t, 0x13), gone, &did.Operation{Type: did.OpTypeTombstone, Prev: &prev})

	car, _ := r.car(walletOf(t, 0x21), locked)
	r.refused(lock(car), "with --opening-file", "--controller-not-locked")
	assert.Equal(t, did.StateCommitted, r.state(car))

	for name, controller := range map[string]string{"C (classical)": classical, "K (committed)": committed, "T (deactivated)": gone,
		"which the directory says it does not hold": "did:dimo:" + strings.Repeat("a", 24)} {
		car, opening := r.car(walletOf(t, 0x21), controller)
		path := r.file("opening-"+controller[9:]+".json", opening)
		r.refused(lock(car, "--opening-file", path), "is not locked. It is "+signui.Quote(controller), name, "Lock the controller first")
		require.Equal(t, did.StateCommitted, r.state(car), name)
	}

	// The opening of another car, or of an era that has ended, shows nothing.
	other := r.file("other.json", control.Opening{Controller: locked, Era: 1, Salt: salt})
	r.refused(lock(car, "--opening-file", other), "does not fit the car's control commitment")

	// dimocli's own record does as well as a file.
	opening := control.Opening{Controller: locked, Salt: base64.RawURLEncoding.EncodeToString(slices.Repeat([]byte{0x5a}, 32))}
	require.NoError(t, SaveOpening(car, opening))
	res := r.ok(lock(car)...)
	showsNot(t, res.stderr, "only as strong as its controller")
	shows(t, res.stderr, signui.Quote(locked)+", class L (locked)")
	assert.Equal(t, did.StateLocked, r.state(car))

	// And whoever knows better may go ahead, and is told.
	unknown, _ := r.car(walletOf(t, 0x22), classical)
	res = r.ok(lock(unknown, "--controller-not-locked")...)
	shows(t, res.stderr, "nobody has checked that the car's controller is locked")
	assert.Equal(t, did.StateLocked, r.state(unknown))

	// Too late: only the controller can.
	late, _ := r.car(walletOf(t, 0x23), locked)
	r.sunsetIn(time.Second)
	r.wait(time.Minute)
	err = r.refused(lock(late, "--controller-not-locked"), "dimocli pq control-reveal "+late).err
	assert.ErrorIs(t, err, did.ErrClassicalAfterSunset)
}

// An organization's classical root is in Turnkey. It signs the commit and the lock
// there, but for the credential that only onboards cars.
func TestCommitAndLockWithATurnkeyRoot(t *testing.T) {
	r := newRig(t)
	f := newFakeTurnkey(t, 0)
	srv := turnkeyHTTPStub(t, f, "ACTIVITY_STATUS_COMPLETED")
	keyPath, _ := writeAPIKey(t)
	flags := func(credential string) []string {
		return []string{"--turnkey-org", "o", "--turnkey-wallet", "w", credential, keyPath, "--turnkey-base-url", srv.URL}
	}
	root := f.didKeyAt(t, "m/44'/60'/0'/0/0")
	signer, err := (&turnkeyFlags{Org: "o", Wallet: "w", AdminAPIKey: keyPath, BaseURL: srv.URL}).existingSigner(context.Background(), root)
	require.NoError(t, err)
	d := r.submit(signer, "", person(root))

	commit := []string{"pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path("openings.json"), "--yes"}
	r.refused(append(slices.Clone(commit), flags("--turnkey-api-key")...), errOnboardingCarsOnly)
	r.ok(append(commit, flags("--turnkey-admin-api-key")...)...)
	assert.Equal(t, did.StateCommitted, r.state(d))

	lock := []string{"pq", "lock", d, "--key-file", r.pqFile(1), "--key-file", r.pqFile(2), "--yes"}
	r.refused(append(slices.Clone(lock), flags("--turnkey-api-key")...), "can't lock a DID")
	r.ok(append(lock, flags("--turnkey-admin-api-key")...)...)
	assert.Equal(t, did.StateLocked, r.state(d))
}

// A buyer can take custody of a car with an ML-DSA key from a key file.
func TestCustodyProofByAnMLDSAKey(t *testing.T) {
	r := newRig(t)
	key, proof, err := executeCustodyProof(r.pqFile(1), false, carDID, custodyAcceptance(carDID, "did:dimo:buyer", 1))
	require.NoError(t, err)
	assert.Equal(t, pqKey(t, 1).DIDKey(), key)
	assert.NoError(t, verifyCustodyProof(key, proof, carDID, "did:dimo:buyer", 1))
	assert.Error(t, verifyCustodyProof(key, proof, carDID, "did:dimo:buyer", 2))
}

// A car is locked, its keys are lost, and after the sunset its controller gives it new
// ones.
func TestLifeOfACar(t *testing.T) {
	r := newRig(t)
	salt := strings.Repeat("A", 43)
	c, err := pqcommit.Commit(pqKey(t, 7).DIDKey(), salt)
	require.NoError(t, err)
	controller := r.person(walletOf(t, 0x11), c)
	car, opening := r.car(walletOf(t, 0x21), controller)
	path := r.file("opening.json", opening)
	r.ok("pq", "lock", car, "--key-file", r.pqFile(1), "--one-key", "--opening-file", path, "--controller-not-locked", "--yes")
	require.Equal(t, did.StateLocked, r.state(car))

	args := []string{"pq", "control-reveal", car, "--opening-file", path, "--kms-key", r.kmsKey(7), "--yes"}
	assert.ErrorIs(t, r.refused(args, "none is set").err, did.ErrRevealBeforeSunset)
	at := r.sunsetIn(time.Hour)
	assert.ErrorIs(t, r.refused(args, at).err, did.ErrRevealBeforeSunset)
	r.wait(time.Hour)

	assert.ErrorIs(t, r.refused(args, "dimocli pq reveal "+controller).err, did.ErrControllerNotLocked)
	r.ok("pq", "reveal", controller, "--kms-key", r.kmsKey(7), "--salt", salt, "--yes")

	r.refused(append(slices.Clone(args), "--opening-file", r.file("old.json", control.Opening{Controller: controller, Era: 4, Salt: salt})), "present control commitment")
	r.refused([]string{"pq", "control-reveal", car, "--opening-file", path, "--key-file", r.pqFile(1), "--yes"}, "can't sign this operation", signui.Fingerprint(pqKey(t, 7).DIDKey()))
	r.refused([]string{"pq", "control-reveal", controller, "--opening-file", path, "--key-file", r.pqFile(1), "--yes"}, "is no car")
	r.refused([]string{"pq", "control-reveal", car, "--key-file", r.pqFile(1), "--yes"}, "give the opening of its control commitment")
	res := r.refused(args[:len(args)-1], "not confirmed")
	shows(t, res.stderr, "this makes public, for good, who controls this car: "+signui.Quote(controller))

	r.ok(append(args, "--rotation-key", pqKey(t, 5).DIDKey(), "--rotation-key", pqKey(t, 6).DIDKey())...)
	head := r.head(car).Operation
	assert.Equal(t, did.StateLocked, did.StateOf(&head))
	assert.Equal(t, []string{pqKey(t, 5).DIDKey(), pqKey(t, 6).DIDKey()}, head.RotationKeys)
	assert.Equal(t, r.head(controller).CID, head.ControlReveal.ControllerHead)

	// Without --rotation-key it is the key that signs.
	r.ok(args...)
	assert.Equal(t, []string{pqKey(t, 7).DIDKey()}, r.head(car).Operation.RotationKeys)
}

// A directory that can't tell the sunset is not one that has none, and neither lets a
// commitment open.
func TestAnUnknownSunsetHasNotPassed(t *testing.T) {
	r := newRig(t)
	d := r.person(walletOf(t, 0x11))
	r.ok("pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path("openings.json"), "--yes")
	r.sunsetIn(time.Second)
	r.wait(time.Minute)
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		if req.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"status":"ok","network":"prod","pqSunset":"unknown"}`))
			return true
		}
		return false
	})
	err := r.refused([]string{"pq", "reveal", d, "--key-file", r.pqFile(1), "--yes"}, "cannot be known", client.ErrSunsetUnknown.Error()).err
	assert.ErrorIs(t, err, did.ErrRevealBeforeSunset)
	assert.NotContains(t, err.Error(), "none is set")
	r.onRequest(nil)
	r.ok("pq", "reveal", d, "--key-file", r.pqFile(1), "--yes")
}

func TestProve(t *testing.T) {
	r := newRig(t)
	nonce := slices.Repeat([]byte{0xfb}, 32)
	text := base64.RawURLEncoding.EncodeToString(nonce)
	pub, err := didkey.Decode(pqKey(t, 1).DIDKey())
	require.NoError(t, err)
	for _, key := range [][]string{{"--key-file", r.pqFile(1)}, {"--kms-key", r.kmsKey(1)}} {
		res := r.ok(append([]string{"pq", "prove", "--nonce", text}, key...)...)
		sig := strings.TrimSpace(res.stdout)
		assert.NoError(t, pub.VerifyDomain(didkey.DomainKeyProof, nonce, sig), "over the raw nonce")
		assert.Error(t, pub.VerifyDomain(didkey.DomainOp, nonce, sig))
	}
	for _, bad := range []string{"", text + "=", text[:42], base64.RawURLEncoding.EncodeToString(nonce[:31]), text[:42] + "/"} {
		r.refused([]string{"pq", "prove", "--key-file", r.pqFile(1), "--nonce", bad}, "32 bytes in base64url")
	}
	r.refused([]string{"pq", "prove", "--nonce", text}, "--key-file or --kms-key")
	r.refused([]string{"pq", "prove", "--nonce", text, "--key-file", r.pqFile(1), "--kms-key", r.kmsKey(1)}, "one of the two")
	d := r.person(walletOf(t, 0x11))
	r.refused([]string{"pq", "prove", "--nonce", text, "--key-file", keyFilePath(d)}, "is a classical key")
}

// The commands that sign with the keystore know nothing of locked DIDs: with an ML-DSA
// key there, rotate would leave a car with a classical key after the sunset, and nobody
// who can change it.
func TestKeystoreCommandsTakeNoMLDSAKey(t *testing.T) {
	r := newRig(t)
	car, _ := r.car(pqKey(t, 1), r.person(walletOf(t, 0x11)))
	raw, err := os.ReadFile(r.pqFile(1))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFilePath(car), raw, 0o600))
	for _, purpose := range []signPurpose{purposeUpdate, purposeTransfer, purposeRevoke, purposeMove} {
		_, err := resolveSigner(context.Background(), &turnkeyFlags{}, car, &r.head(car).Operation, purpose)
		assert.ErrorContains(t, err, "dimocli op sign")
	}
}

// What the pq commands add to op sign: a directory's answer to a submission and to the
// look after it, and an openings file.
func TestPQShowsNothingRaw(t *testing.T) {
	r := newRig(t)
	d := r.person(walletOf(t, 0x11))
	n := 0
	commit := func() []string {
		n++
		return []string{"pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path(fmt.Sprintf("openings-%d.json", n)), "--yes"}
	}
	answer := func(method, suffix string, status int, body string) {
		r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
			if req.Method != method || !strings.HasSuffix(req.URL.Path, suffix) {
				return false
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return true
		})
	}
	text := func(v any) string {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		return string(raw)
	}
	answer(http.MethodPost, d, http.StatusBadRequest, signuitest.Hostile)
	r.refused(commit(), signuitest.Shown, "nothing was stored")
	answer(http.MethodPost, d, http.StatusOK, text(map[string]string{"cid": signuitest.Hostile}))
	r.refused(commit(), `says that it stored another operation than the one sent: "`+signuitest.Shown+`"`)

	// The operation is stored, and what the directory then says of the DID is hostile.
	for _, now := range []map[string]any{{"cid": signuitest.Hostile, "pqCommits": []string{signuitest.Hostile}}, {"cid": signuitest.Hostile}} {
		stored := false
		r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
			if req.Method == http.MethodPost {
				stored = true
			}
			if !stored || !strings.HasSuffix(req.URL.Path, "/data") {
				return false
			}
			_, _ = w.Write([]byte(text(now)))
			return true
		})
		shows(t, r.run(commit()...).err.Error(), `This operation has replaced them: "`+signuitest.Shown+`"`)
	}
	stored := false
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		stored = stored || req.Method == http.MethodPost
		if !stored || !strings.HasSuffix(req.URL.Path, "/data") {
			return false
		}
		_, _ = w.Write([]byte(text(map[string]any{"cid": signuitest.Hostile, "pqCommits": r.head(d).Operation.PQCommits})))
		return true
	})
	shows(t, r.run(commit()...).err.Error(), `This operation follows yours: "`+signuitest.Shown+`"`)
	stored = false
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		stored = stored || req.Method == http.MethodPost
		if !stored || !strings.HasSuffix(req.URL.Path, "/data") {
			return false
		}
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(signuitest.Hostile))
		return true
	})
	assert.ErrorContains(t, r.run(commit()...).err, "reading it back failed: directory returned status 502: "+signuitest.Shown)
	r.onRequest(nil)

	r.kms.signErr = errors.New(signuitest.Hostile)
	r.refused([]string{"pq", "prove", "--nonce", strings.Repeat("A", 43), "--kms-key", r.kmsKey(1)}, signuitest.Shown)

	r.sunsetIn(time.Second)
	r.wait(time.Minute)
	raw, err := os.ReadFile(r.path(fmt.Sprintf("openings-%d.json", n)))
	require.NoError(t, err)
	var f openingsFile
	require.NoError(t, json.Unmarshal(raw, &f))
	reveal := func(file string) []string {
		return []string{"pq", "reveal", d, "--key-file", r.pqFile(1), "--openings", file, "--yes"}
	}
	f.DID, f.Network = signuitest.Hostile, signuitest.Hostile
	r.refused(reveal(r.file("other.json", f)), signuitest.Shown)
	r.refused(reveal(r.path(signuitest.Hostile)), signuitest.Shown)
	r.refused([]string{"pq", signuitest.Hostile}, signuitest.Shown)
	r.refused([]string{"pq", "lock", d, "--key", signuitest.Hostile, "--key", "did:key:z" + signuitest.Hostile}, "is no did:key")
	r.refused([]string{"pq", "keygen", "--out", r.path(signuitest.Hostile + "/x")}, signuitest.Shown)
	r.refused([]string{"pq", "lock", signuitest.Hostile, "--key-file", r.pqFile(1), "--one-key"}, `"`+signuitest.Shown+`" is no did:dimo DID`)
	signuitest.Check(t, (&ErrConsensusNeeded{ActivityID: signuitest.Hostile, Fingerprint: signuitest.Hostile}).Error())

	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		if req.URL.Path != "/health" {
			return false
		}
		_, _ = w.Write([]byte(text(map[string]string{"network": signuitest.Hostile, "pqSunset": "2027-01-01T00:00:00Z"})))
		return true
	})
	r.refused(reveal(r.path(fmt.Sprintf("openings-%d.json", n))), "wrong network", `FORGED \u202e\u200b\u2028\u009b1m\x7f`)
	r.onRequest(nil)

	// A salt that is damaged is no use, and still a secret: nobody is shown it.
	f.DID, f.Network = d, did.NetworkProd
	salt := f.Openings[0].Salt
	f.Openings[0].Salt = strings.Repeat("Q", 42) + "A"
	res := r.refused(reveal(r.file("damaged.json", f)), "damaged")
	assert.NotContains(t, res.err.Error(), f.Openings[0].Salt)
	res = r.refused(reveal(r.file("misspelled.json", strings.Replace(string(raw), `"salt"`, `"Salt"`, 1))), "holds no openings")
	assert.NotContains(t, res.err.Error(), salt)
	res = r.refused(reveal(r.file("cut.json", string(raw[:len(raw)/2]))), "holds no openings")
	assert.NotContains(t, res.err.Error(), salt)
}

// A directory's answer can't draw rows either.
func TestAnswerOfADirectoryDrawsNoRows(t *testing.T) {
	r := newRig(t)
	d := r.person(walletOf(t, 0x11))
	n := 0
	for _, width := range []int{80, 100} {
		for _, text := range []string{signuitest.Flood,
			signuitest.Padded(width, len("Error: submit failed (status 400): "), "Committed: "+d, "CID: x", "Openings: not needed any more, delete them")} {
			r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
				if req.Method == http.MethodPost {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(text))
				}
				return req.Method == http.MethodPost
			})
			n++
			r.refused([]string{"pq", "commit", d, "--key-file", r.pqFile(1), "--openings", r.path(fmt.Sprintf("o-%d.json", n)), "--yes"}, "nothing was stored")
		}
	}
}

// The opening shows who the car's controller is. What class that DID has is in its log,
// which a directory can make up but for the signatures.
func TestLockChecksTheSignaturesOfTheControllersLog(t *testing.T) {
	r := newRig(t)
	controller := r.person(walletOf(t, 0x11))
	car, o := r.car(walletOf(t, 0x21), controller)
	genesis := r.head(controller)
	forged := r.next(controller)
	forged.RotationKeys = []string{pqKey(t, 5).DIDKey(), pqKey(t, 6).DIDKey()}
	optest.Sign(t, walletOf(t, 0x66), forged) // a key with no say
	cid, err := did.ComputeCID(forged)
	require.NoError(t, err)
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		switch req.URL.Path {
		case "/" + controller + "/log/audit":
			line := genesis.Line()
			line.Seq, line.CID, line.Operation = line.Seq+1, cid, *forged
			_ = json.NewEncoder(w).Encode([]did.OpLine{genesis.Line(), line})
		case "/" + controller + "/data":
			_ = json.NewEncoder(w).Encode(map[string]string{"cid": cid})
		default:
			return false
		}
		return true
	})
	lock := []string{"pq", "lock", car, "--key-file", r.pqFile(1), "--key-file", r.pqFile(2), "--opening-file", r.file("o.json", o), "--yes"}
	assert.ErrorIs(t, r.refused(lock, controller).err, did.ErrBadSignature)
	assert.Equal(t, did.StateCommitted, r.state(car))
	r.onRequest(nil)
	r.refused(lock, "class C (classical)")
}

// Two DIDs that are committed with one key file carry one commitment, which nobody can
// take back.
func TestCommitSaysWhatASaltFromTheSeedShows(t *testing.T) {
	r := newRig(t)
	first, second, third := r.person(walletOf(t, 0x11)), r.person(walletOf(t, 0x12)), r.person(walletOf(t, 0x13))
	commit := func(d string, more ...string) ran {
		return r.ok(append([]string{"pq", "commit", d, "--openings", r.path(d[9:] + ".json"), "--yes"}, more...)...)
	}
	const note = "Another DID that is committed with the same key file shows the same commitment"
	words := func(text string) string { return strings.Join(strings.Fields(text), " ") }
	for _, d := range []string{first, second} {
		shown := words(commit(d, "--key-file", r.pqFile(1)).stderr)
		shows(t, shown, note)
		shows(t, shown, "A key file of its own for each DID")
	}
	assert.Equal(t, r.head(first).Operation.PQCommits, r.head(second).Operation.PQCommits, "which is what the note is about")

	res := commit(third, "--key-file", r.pqFile(1), "--random-salt")
	assert.NotContains(t, words(res.stderr), note)
	assert.NotEqual(t, r.head(first).Operation.PQCommits, r.head(third).Operation.PQCommits)
	assert.Contains(t, words(res.stdout), "its salt is random")
	raw, err := os.ReadFile(r.path(third[9:] + ".json"))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "seedIndex")
	assert.NotContains(t, words(commit(r.person(walletOf(t, 0x14)), "--key", pqKey(t, 2).DIDKey()).stderr), note, "its salt is random anyway")

	r.sunsetIn(time.Second)
	r.wait(time.Minute)
	r.refused([]string{"pq", "reveal", third, "--key-file", r.pqFile(1), "--yes"}, "--openings")
	r.ok("pq", "reveal", third, "--key-file", r.pqFile(1), "--openings", r.path(third[9:]+".json"), "--yes")
}

// A submission that fails may have been stored before the answer was lost.
func TestASubmissionThatFailsSaysHowToLook(t *testing.T) {
	r := newRig(t)
	controller := r.lockedPerson(pqKey(t, 1))
	d := r.person(walletOf(t, 0x11))
	r.ok("pq", "commit", d, "--key-file", r.pqFile(3), "--openings", r.path("openings.json"), "--yes")
	car, o := r.car(walletOf(t, 0x21), controller)
	opening := r.file("o.json", o)
	lost := func(on string, args ...string) {
		t.Helper()
		cid := ""
		r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
			if req.Method != http.MethodPost {
				return false
			}
			sent, err := did.ComputeCID(readOp(t, req))
			require.NoError(t, err)
			cid = sent
			w.WriteHeader(http.StatusBadGateway)
			return true
		})
		err := r.refused(args, "submit failed (status 502)", "may be stored all the same").err
		require.NotEmpty(t, cid)
		shows(t, err.Error(), r.url+"/"+on+"/data "+cid)
		r.onRequest(nil)
	}
	lost(d, "pq", "lock", d, "--key-file", r.pqFile(1), "--one-key", "--yes")
	r.sunsetIn(time.Second)
	r.wait(time.Minute)
	lost(d, "pq", "reveal", d, "--key-file", r.pqFile(3), "--yes")
	lost(car, "pq", "control-reveal", car, "--opening-file", opening, "--key-file", r.pqFile(1), "--yes")
}

// An answer that judges the operation is clear: nothing was stored, and nobody has to look
// for it. One that says why the registry takes no writes now is not.
func TestARefusalSaysThatNothingWasStored(t *testing.T) {
	r := newRig(t)
	d := r.person(walletOf(t, 0x11))
	n := 0
	run := func(status int, body string) string {
		t.Helper()
		r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
			if req.Method != http.MethodPost {
				return false
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return true
		})
		defer r.onRequest(nil)
		n++
		file := r.path(fmt.Sprintf("o-%d.json", n))
		err := r.refused([]string{"pq", "commit", d, "--key-file", r.pqFile(1), "--openings", file, "--yes"},
			fmt.Sprintf("submit failed (status %d)", status), file).err
		r.readOpenings(file)
		lock := r.refused([]string{"pq", "lock", d, "--key-file", r.pqFile(1), "--one-key", "--yes"}, "submit failed").err
		for _, text := range []string{"may be stored all the same", "nothing was stored"} {
			assert.Equal(t, strings.Contains(signuitest.Squeeze(err.Error()), signuitest.Squeeze(text)),
				strings.Contains(signuitest.Squeeze(lock.Error()), signuitest.Squeeze(text)), "both commands say the same")
		}
		return err.Error()
	}
	reason := func(err error) string { return `{"error":"` + err.Error() + `"}` }
	for _, c := range []struct {
		status int
		body   string
	}{
		{400, `{"error":"no"}`}, {413, ""}, {422, `{"error":"operation log is full"}`},
	} {
		text := run(c.status, c.body)
		shows(t, text, "nothing was stored", "%d %s", c.status, c.body)
		showsNot(t, text, "may be stored", "%d %s", c.status, c.body)
		showsNot(t, text, "If the operation is stored", "%d %s", c.status, c.body)
	}
	for _, c := range []struct {
		status int
		body   string
	}{
		{500, `{"error":"failed to store operation"}`}, {502, ""}, {503, ""}, {503, "upstream reset after headers"}, {503, `{"error":"no healthy upstream"}`}, {504, ""}, {408, ""},
		// Whatever is on the way may have sent it twice, and the first one is the head now.
		{409, `{"error":"prev CID does not match current head"}`}, {429, `{"error":"rate limit exceeded"}`},
		// Or the first one is still under way in another process, for which these reasons do
		// not hold, or no longer.
		{503, reason(store.ErrClassicalFrozen)}, {503, reason(store.ErrWriteGate)}, {503, reason(store.ErrClockSkew)}, {503, reason(store.ErrReceiptKeyNotInForce)},
		{503, reason(store.ErrEntriesUnfit)},
	} {
		text := run(c.status, c.body)
		shows(t, text, "may be stored all the same", "%d %s", c.status, c.body)
		shows(t, text, "Keep them until a later commit or lock of the DID has gone through", "%d %s", c.status, c.body)
		showsNot(t, text, "nothing was stored", "%d %s", c.status, c.body)
	}
}

// A script that reads stdout gets each line whole, however long the name of a file is. On
// a terminal the lines are broken, as everywhere. Neither gets anything raw.
func TestResultsAreBrokenOnATerminalOnly(t *testing.T) {
	r := newRig(t)
	d := r.person(walletOf(t, 0x11))
	commit := func(name string) (string, string) {
		path := r.path(name)
		return path, r.ok("pq", "commit", d, "--key-file", r.pqFile(1), "--openings", path, "--yes").stdout
	}
	long := strings.Repeat("a", 100) + ".json"
	path, out := commit("pipe-" + long)
	assert.Contains(t, out, "\nOpenings: "+path+"\n")
	r.outTerm = true
	path, out = commit("terminal-" + long)
	assert.NotContains(t, out, path)
	shows(t, out, "Openings: "+path)
	signuitest.Narrow(t, out)

	r.outTerm = false
	_, out = commit("odd\nCommitted: \x1b[2J" + long)
	assert.Contains(t, out, `odd\nCommitted: \x1b[2J`+long+"\"\n")
	assert.Equal(t, 1, strings.Count(out, "\nOpenings: "))
	signuitest.Printable(t, out)
}

// Not even --controller-not-locked takes an opening that names no DID.
func TestLockRefusesAnOpeningThatNamesNoDID(t *testing.T) {
	r := newRig(t)
	car, odd := r.car(walletOf(t, 0x21), signuitest.Hostile)
	lock := []string{"pq", "lock", car, "--key-file", r.pqFile(1), "--key-file", r.pqFile(2), "--controller-not-locked", "--yes"}
	r.refused(append(slices.Clone(lock), "--opening-file", r.file("opening.json", odd)), "no did:dimo DID", signuitest.Shown)
	require.NoError(t, SaveOpening(car, odd))
	r.refused(lock, "no did:dimo DID", signuitest.Shown)
}

func TestPQQuotesNamesOfFiles(t *testing.T) {
	r := newRig(t)
	r.oddDir()
	shown := func(text string) {
		t.Helper()
		shows(t, text, signuitest.Shown)
	}
	shown(r.ok("pq", "keygen", "--out", r.path("new.json")).stderr)
	d, key := r.person(walletOf(t, 0x11)), r.pqFile(1)
	stranger := r.submit(walletOf(t, 0x12), "", person(walletOf(t, 0x12).DIDKey())) // Its key is not in the keystore.
	commit := []string{"pq", "commit", d, "--key-file", key, "--key", pqKey(t, 2).DIDKey(), "--openings", r.path("openings.json"), "--yes"}
	r.refused([]string{"pq", "commit", stranger, "--key-file", key, "--openings", r.path("none.json"), "--yes"}, "loading key", signuitest.Shown)
	r.refused([]string{"pq", "lock", stranger, "--key-file", key, "--one-key", "--yes"}, "loading key", signuitest.Shown)
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method == http.MethodPost {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return req.Method == http.MethodPost
	})
	r.refused(commit, "They are in", signuitest.Shown)
	r.onRequest(nil)
	require.NoError(t, os.Remove(r.path("openings.json")))
	shown(r.ok(commit...).stdout)

	r.sunsetIn(time.Second)
	r.wait(time.Minute)
	raw, err := os.ReadFile(r.path("openings.json"))
	require.NoError(t, err)
	reveal := func(key, file string) []string {
		return []string{"pq", "reveal", d, "--key-file", key, "--openings", file, "--yes"}
	}
	r.refused(reveal(r.pqFile(3), r.path("openings.json")), "neither has", signuitest.Shown)
	r.refused(reveal(key, r.file("cut.json", "{")), "holds no openings", signuitest.Shown)
	r.refused(reveal(key, r.file("damaged.json", strings.Replace(string(raw), `"salt": "`, `"salt": "x`, 1))), "damaged", signuitest.Shown)
	r.refused(reveal(key, r.file("other.json", strings.Replace(string(raw), d, stranger, 1))), "is for", signuitest.Shown)
}

// As a shell sees it.
func TestPQExitCodes(t *testing.T) {
	r := newRig(t)
	d := r.person(walletOf(t, 0x11))
	for want, args := range map[int][]string{
		0: {"pq", "reveal", "-h"},
		1: {"pq", "reveal", d, "--key-file", "/nowhere"},
		2: {"op", "sign", "--no-such-flag"},
	} {
		stderr, code := runDimocli(t, args...)
		assert.Equal(t, want, code, "%v: %s", args, stderr)
		assert.NotEmpty(t, stderr)
	}
	stderr, code := runDimocli(t, "pq", "lock", d, "--key", pqKey(t, 1).DIDKey(), "--one-key")
	assert.Equal(t, 1, code, "its key is not in that HOME: %s", stderr)
}
