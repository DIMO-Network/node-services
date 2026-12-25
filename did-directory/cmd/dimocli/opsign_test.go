package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui/signuitest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/app"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unsignedJSON is an operation as a console hands it over to be signed.
func unsignedJSON(t *testing.T, op *did.Operation) string {
	t.Helper()
	raw, err := json.Marshal(op.ToUnsigned())
	require.NoError(t, err)
	return string(raw)
}

// signOp is the command line that signs op.
func (r *rig) signOp(d string, op *did.Operation, more ...string) []string {
	r.t.Helper()
	return append([]string{"op", "sign", "--did", d, r.file("op.json", unsignedJSON(r.t, op))}, more...)
}

// opening is a control opening whose salt is one byte over and over.
func opening(controller string, era uint64, b byte) control.Opening {
	return control.Opening{Controller: controller, Era: era, Salt: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))}
}

func commitTo(t *testing.T, o control.Opening) *string {
	t.Helper()
	c, err := control.Commit(o)
	require.NoError(t, err)
	return &c
}

// The texts are what a customer's security officer reads before they sign. Every key,
// DID and time here is fixed, so a change of a text is a change of these.
func TestOpSignShowsTheChange(t *testing.T) {
	r := newRig(t)
	wallet := walletOf(t, 0x11)
	d := r.person(wallet)

	t.Run("a lock", func(t *testing.T) {
		op := r.next(d)
		op.RotationKeys = []string{pqKey(t, 1).DIDKey(), pqKey(t, 2).DIDKey()}
		assert.Equal(t, `The operation
  DID        did:dimo:lpjao45dwyfgdtucfimfuxc7
  type       plc_operation: an update
  follows    QmUX5ZUvgiRWZTjRVXr78rWaL78aupcGg8G9viPrMXMGJW
             the DID's latest operation, says the directory
  signs now  8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...9fk5svmJ)
  class      C (classical) -> L (locked)
  sunset     none is set, says the directory
  directory  `+r.url+`

Rotation keys, which can change the DID
  removes  8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...9fk5svmJ)
  adds     a7b0-e01a-1010-0cf9-b790  (ML-DSA-65, did:key:z5FbkD4B...rShtHiop)
  adds     f8e9-eaa5-09c8-5e46-495a  (ML-DSA-65, did:key:z5FbTvv1...SiBxRUyU)
  first    a7b0-e01a-1010-0cf9-b790  (ML-DSA-65, did:key:z5FbkD4B...rShtHiop)
           is the first one now

Verification methods, which sign in and sign data as the DID
  keeps    #signing
           8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...9fk5svmJ)

None, before it or after: commitments, services, other names

WARNING: this locks the DID. From now on only the ML-DSA rotation keys can
change it. No classical key can undo that, not even the one it had until now.

WARNING: this takes a rotation key away from you. The key that signs now can
change nothing on this DID after it.

NOTE: none of the verification methods is a rotation key any more. dauth gives
the scope approve only to a sign-in with a rotation key, so it will refuse that
to this DID.

NOTE: what the directory says is its word alone. The signatures of every
operation that it showed were checked here, so without a key of the operation's
DID it can't have made one up. It can hold back newer ones, and it can be wrong
about the sunset.

WARNING: the keys that change, once more. Compare each with the one you expect.
Rotation keys, which can change the DID
  removes  8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...9fk5svmJ)
  adds     a7b0-e01a-1010-0cf9-b790  (ML-DSA-65, did:key:z5FbkD4B...rShtHiop)
  adds     f8e9-eaa5-09c8-5e46-495a  (ML-DSA-65, did:key:z5FbTvv1...SiBxRUyU)
  first    a7b0-e01a-1010-0cf9-b790  (ML-DSA-65, did:key:z5FbkD4B...rShtHiop)
           is the first one now

Signed. Nothing was submitted.
`, r.ok(r.signOp(d, op, "--key-file", keyFilePath(d), "--yes")...).stderr)
	})

	t.Run("a commitment swap", func(t *testing.T) {
		salt := strings.Repeat("A", 43)
		mine, err := pqcommit.Commit(pqKey(t, 1).DIDKey(), salt)
		require.NoError(t, err)
		theirs, err := pqcommit.Commit(pqKey(t, 2).DIDKey(), salt)
		require.NoError(t, err)
		op := r.next(d)
		op.PQCommits = []string{mine}
		r.submit(wallet, d, op)
		op = r.next(d)
		op.PQCommits = []string{theirs}
		assert.Equal(t, `The operation
  DID        did:dimo:lpjao45dwyfgdtucfimfuxc7
  type       plc_operation: an update
  follows    `+r.head(d).CID+`
             the DID's latest operation, says the directory
  signs now  8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...9fk5svmJ)
  class      K (committed), as before
  sunset     none is set, says the directory
  directory  `+r.url+`

Rotation keys, which can change the DID
  keeps    8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...9fk5svmJ)

Commitments to post-quantum keys, which can take the DID over after the sunset
  removes  `+mine+`
  adds     `+theirs+`

Verification methods, which sign in and sign data as the DID
  keeps    #signing
           8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...9fk5svmJ)

None, before it or after: services, other names

WARNING: this drops commitments of the DID, 1 in all. The keys and recovery
codes behind them can't take the DID over any more, and their openings are
worth nothing.

NOTE: a commitment hides its key, and whoever has that key can take the DID
after the sunset. Each one that is added must be yours: your openings file
lists them.

NOTE: what the directory says is its word alone. The signatures of every
operation that it showed were checked here, so without a key of the operation's
DID it can't have made one up. It can hold back newer ones, and it can be wrong
about the sunset.

Signed. Nothing was submitted.
`, r.ok(r.signOp(d, op, "--key-file", keyFilePath(d), "--yes")...).stderr)
	})

	t.Run("a transfer", func(t *testing.T) {
		seller := r.lockedPerson(pqKey(t, 5))
		car, _ := r.car(pqKey(t, 6), seller)
		at := r.now().Format(time.RFC3339)
		op := &did.Operation{Type: did.OpTypeTransfer, RotationKeys: []string{pqKey(t, 7).DIDKey()}, AlsoKnownAs: []string{},
			Services:          map[string]did.Service{control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable}},
			ControlCommitment: commitTo(t, opening(d, 1, 0x01)), EffectiveAt: &at, Prev: &r.head(car).CID}
		assert.Equal(t, `The operation
  DID        did:dimo:vjdtxnrvlp2pb7zlcms7go4i
  type       dimo_transfer: hands the car to a new
             controller, and starts era 1
  follows    QmZoM1x8K9jfWoyEVCuUwBJtJ2M9fNeT92MET8Gd5vuq2L
             the DID's latest operation, says the directory
  effective  2027-03-01T12:00:00Z
  signs now  0788-1f78-c97a-c93d-64f8  (ML-DSA-65, did:key:z5FbhwzP...12djhDte)
  class      L (locked), as before
  sunset     none is set, says the directory
  directory  `+r.url+`

Rotation keys, which can change the DID
  removes  0788-1f78-c97a-c93d-64f8  (ML-DSA-65, did:key:z5FbhwzP...12djhDte)
  adds     80b5-b4b6-f802-4144-d805  (ML-DSA-65, did:key:z5FbXryZ...EhDpFbNT)

Control commitment, which hides who controls the car
  removes  sha256:ikBc1236XHgcEg5lNUPfYGgpmygL-Go10hv1-_JG67o
  adds     sha256:KvdbY0SZOOmPPbMTrMgTJJJ3dxOlPoAwtae57JnlNv8

Services
  adds     #dimo_prior_era  "DimoPriorEraMode"  "erasable"

None, before it or after: commitments, verification methods, other names

WARNING: nobody has checked that the car's controller is locked. A locked car
is only as strong as its controller: whoever takes the controller with its
classical key before the sunset has this car after it. Lock the controller
first. The registry does not know who that is: the opening of the control
commitment tells (--opening-file).

WARNING: one rotation key is left. If it is lost, only the car's controller can
change the car, and only after the sunset.

WARNING: this takes a rotation key away from you. The key that signs now can
change nothing on this DID after it.

WARNING: this changes who controls the car, from its effective time on. The
commitment hides who the controller is then: sign only if you have it from
somebody you trust.

WARNING: it lets the new controller erase the car's history from before the
transfer.

NOTE: the registry takes this operation only until 2027-03-01T12:05:00Z, 5
minutes after its effective time.

NOTE: what the directory says is its word alone. The signatures of every
operation that it showed were checked here, so without a key of the operation's
DID it can't have made one up. It can hold back newer ones, and it can be wrong
about the sunset.

WARNING: the keys that change, once more. Compare each with the one you expect.
Rotation keys, which can change the DID
  removes  0788-1f78-c97a-c93d-64f8  (ML-DSA-65, did:key:z5FbhwzP...12djhDte)
  adds     80b5-b4b6-f802-4144-d805  (ML-DSA-65, did:key:z5FbXryZ...EhDpFbNT)

Signed. Nothing was submitted.
`, r.ok(r.signOp(car, op, "--key-file", r.pqFile(6), "--yes")...).stderr)
	})
}

// What comes out is what went in, with the key's alg and a signature: the registry takes
// it, and nothing else was signed.
func TestOpSignSignsTheOperationItShowed(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	op := r.next(d)
	op.RotationKeys = append(op.RotationKeys, pqKey(t, 2).DIDKey())
	op.AlsoKnownAs = nil // as an encoder may write an empty one

	res := r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes")...)
	signed, err := did.DecodeOperation([]byte(res.stdout))
	require.NoError(t, err)
	want := *op
	want.AlsoKnownAs, want.Alg, want.Sig = []string{}, didkey.AlgMLDSA65, signed.Sig
	assert.Equal(t, &want, signed)
	shows(t, res.stderr, "adds     "+signui.DescribeKey(pqKey(t, 2).DIDKey()))

	// To a file, and never over one.
	out := r.path("signed.json")
	res = r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes", "--out", out)...)
	assert.Empty(t, res.stdout)
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	info, err := os.Stat(out)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	signed, err = did.DecodeOperation(raw)
	require.NoError(t, err)
	r.kmsKey(1)
	r.refused(r.signOp(d, op, "--kms-key", testARN+"01", "--yes", "--out", out), out+" exists")
	assert.Empty(t, r.kms.signed, "nothing is signed that can't be written")

	_, err = client.New(r.url).Submit(context.Background(), d, signed)
	require.NoError(t, err)
	assert.Len(t, r.head(d).Operation.RotationKeys, 2)

	// One that is signed already is signed again, and its alg is the key's.
	op = r.next(d)
	op.AlsoKnownAs = []string{"at://a"}
	op.Alg, op.Sig = didkey.AlgES256, "whatever"
	res = r.ok("op", "sign", "--did", d, r.file("signed-before.json", op), "--key-file", r.pqFile(2), "--yes")
	shows(t, res.stderr, `the operation will name that algorithm. In the file it is "ES256"`)
	signed, err = did.DecodeOperation([]byte(res.stdout))
	require.NoError(t, err)
	assert.Equal(t, didkey.AlgMLDSA65, signed.Alg)
}

// If package operation ever changes what it signs, the signature is thrown away.
func TestSignThrowsAwayWhatWasNotShown(t *testing.T) {
	r := newRig(t)
	genesis := person(pqKey(t, 1).DIDKey())
	genesis.RotationKeys = append(genesis.RotationKeys, pqKey(t, 2).DIDKey())
	d := r.submit(pqKey(t, 1), "", genesis)
	view, err := viewRegistry(context.Background(), client.New(r.url))
	require.NoError(t, err)
	op := r.next(d).ToUnsigned()
	op.Alg, op.AlsoKnownAs = didkey.AlgMLDSA65, nil // operation.Sign writes [] for it.
	tool := &signTool{now: r.now}
	p := &proposal{view: view, did: d, op: op, signer: pqKey(t, 1).DIDKey()}
	_, err = tool.sign(context.Background(), p, pqKey(t, 1))
	assert.ErrorContains(t, err, "not what was shown")
	op.AlsoKnownAs = []string{}
	_, err = tool.sign(context.Background(), p, pqKey(t, 2))
	assert.ErrorContains(t, err, "not what was shown", "another key than the one that was shown, though it may sign too")
	_, err = tool.sign(context.Background(), p, pqKey(t, 1))
	assert.NoError(t, err)
	_, err = tool.sign(context.Background(), p, brokenSigner{pqKey(t, 1)})
	assert.ErrorContains(t, err, signuitest.Shown)
}

// brokenSigner is a key service that answers with an error of its own words.
type brokenSigner struct{ opSigner }

func (brokenSigner) SignDomain(context.Context, string, []byte) (string, error) {
	return "", errors.New(signuitest.Hostile)
}

func TestOpSignRefusesAStalePrev(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	genesis := r.head(d)
	stale := r.next(d)
	fresh := r.next(d)
	fresh.AlsoKnownAs = []string{"at://a"}
	r.submit(pqKey(t, 1), d, fresh)
	ref := r.kmsKey(1)

	r.refused(r.signOp(d, stale, "--kms-key", ref, "--yes"), genesis.CID, "the latest one is "+r.head(d).CID, "made again")
	// The registry's word alone is not enough for it: the CID is counted here.
	head := r.head(d)
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		if !strings.HasSuffix(req.URL.Path, "/log/audit") {
			return false
		}
		forged, first := head.Line(), genesis.Line()
		forged.Operation.AlsoKnownAs = []string{"at://shown"}
		_ = json.NewEncoder(w).Encode([]did.OpLine{first, forged})
		return true
	})
	next := r.next(d)
	r.refused(r.signOp(d, next, "--kms-key", ref, "--yes"), "is behind")
	// Nor does another DID's log pass for this one's.
	other := r.head(r.lockedPerson(pqKey(t, 2)))
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		if !strings.HasSuffix(req.URL.Path, "/log/audit") {
			return false
		}
		_ = json.NewEncoder(w).Encode([]did.OpLine{other.Line()})
		return true
	})
	r.refused(r.signOp(d, next, "--kms-key", ref, "--yes"), "the log of another DID")
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		if !strings.HasSuffix(req.URL.Path, "/log/audit") {
			return false
		}
		loose := head.Line()
		loose.Operation.Prev = &other.CID
		_ = json.NewEncoder(w).Encode([]did.OpLine{genesis.Line(), loose})
		return true
	})
	r.refused(r.signOp(d, next, "--kms-key", ref, "--yes"), "has a gap")
	r.onRequest(nil)
	assert.Empty(t, r.kms.signed)
	r.ok(r.signOp(d, next, "--kms-key", ref, "--yes")...)
}

func TestOpSignNeedsConfirmation(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	op := r.next(d)
	op.AlsoKnownAs = []string{"at://a"}
	args := r.signOp(d, op, "--kms-key", r.kmsKey(1), "--out", r.path("signed.json"))

	res := r.refused(args, "not confirmed", "--yes")
	shows(t, res.stderr, `adds     "at://a"`, "what there is to confirm is shown")
	r.stdin = "yes\n" // from a pipe
	r.refused(args, "not confirmed")
	r.terminal = true
	for _, answer := range []string{"", "\n", "y\n", "no\n", "YES\n"} {
		r.stdin = answer
		r.refused(args, "not confirmed")
	}
	assert.Empty(t, r.kms.signed)
	assert.NoFileExists(t, r.path("signed.json"))
	r.stdin = "yes\n"
	r.ok(args...)
	assert.Len(t, r.kms.signed, 1)
	assert.FileExists(t, r.path("signed.json"))
}

// KMS gets the mu of what was shown, and never the operation.
func TestOpSignWithFakeKMSNeverSendsTheMessage(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	op := r.next(d)
	op.AlsoKnownAs = []string{"at://a"}
	res := r.ok(r.signOp(d, op, "--kms-key", r.kmsKey(1), "--yes")...)
	assert.Equal(t, []string{"eu-central-1"}, r.kms.regions)

	signed, err := did.DecodeOperation([]byte(res.stdout))
	require.NoError(t, err)
	m, err := signed.SigningBytes()
	require.NoError(t, err)
	pub, err := didkey.Decode(pqKey(t, 1).DIDKey())
	require.NoError(t, err)
	mu, err := didkey.MLDSAMu(pub, didkey.DomainOp, m)
	require.NoError(t, err)
	require.Len(t, r.kms.signed, 1)
	assert.Equal(t, mu[:], r.kms.signed[0].Message)
	assert.Equal(t, types.MessageTypeExternalMu, r.kms.signed[0].MessageType)
	assert.NoError(t, pub.VerifyDomain(didkey.DomainOp, m, signed.Sig))

	// Without --kms-key nobody asks AWS for anything.
	r.kms.regions = nil
	r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes")...)
	assert.Empty(t, r.kms.regions)
}

// What the registry would refuse is not signed, and nor is what this dimocli could show
// only in part.
func TestOpSignRefuses(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	good := unsignedJSON(t, r.next(d))
	ref := r.kmsKey(1)
	files := 0
	sign := func(text string) []string {
		files++
		return []string{"op", "sign", "--kms-key", ref, "--yes", "--did", d, r.file(fmt.Sprintf("op-%d.json", files), text)}
	}
	edit := func(from, to string) []string {
		t.Helper()
		require.Contains(t, good, from)
		return sign(strings.Replace(good, from, to, 1))
	}
	commit, err := pqcommit.Commit(pqKey(t, 2).DIDKey(), strings.Repeat("A", 43))
	require.NoError(t, err)
	for name, c := range map[string]struct {
		args []string
		err  error
		says string
	}{
		"an unknown field":        {edit(`{"type"`, `{"memo":"sign me","type"`), did.ErrUnknownField, "memo"},
		"a field in another case": {edit(`"alsoKnownAs"`, `"AlsoKnownAs"`), did.ErrUnknownField, ""},
		"a field twice":           {edit(`"services":{}`, `"services":{},"services":{}`), did.ErrUnknownField, ""},
		"two operations":          {sign(good + good), nil, "holds no operation"},
		"a list":                  {sign("[" + good + "]"), nil, "holds no operation"},
		"an unknown type":         {edit(`"plc_operation"`, `"dimo_lend"`), nil, `unknown operation type "dimo_lend"`},
		"no rotation key":         {edit(`"rotationKeys":["`+pqKey(t, 1).DIDKey()+`"]`, `"rotationKeys":[]`), nil, "at least one rotation key"},
		"commitments and a lock":  {edit(`"services":{}`, `"services":{},"pqCommits":["`+commit+`"]`), did.ErrCommitOnLockedDID, ""},
		"a network":               {edit(`{"type":"plc_operation"`, `{"type":"plc_operation","network":"const1"`), did.ErrNetwork, ""},
	} {
		res := r.refused(c.args, c.says)
		if c.err != nil {
			assert.ErrorIs(t, res.err, c.err, name)
		}
		assert.Empty(t, res.stdout, name)
	}

	// The wrong key, the wrong DID, no DID.
	r.refused([]string{"op", "sign", "--key-file", r.pqFile(3), "--did", d, r.file("op.json", good), "--yes"}, "this key can't sign this operation:\n"+signui.DescribeKey(pqKey(t, 3).DIDKey()), "It takes one of these:\n"+signui.DescribeKey(pqKey(t, 1).DIDKey()))
	other := r.person(walletOf(t, 0x11))
	r.refused([]string{"op", "sign", "--kms-key", ref, "--did", other, r.file("op.json", good), "--yes"}, "a state that the DID has left")
	r.refused([]string{"op", "sign", "--kms-key", ref, r.file("op.json", good), "--yes"}, "does not say which: give --did")
	r.refused([]string{"op", "sign", "--did", d, r.file("op.json", good)}, "--key-file or --kms-key")
	r.refused([]string{"op", "sign", "--kms-key", ref, "--did", d}, "takes one file")
	r.refused([]string{"op", "sign", "--kms-key", ref, "--did", d, r.file("op.json", good), "--opening-file", r.file("o.json", opening(d, 0, 1)), "--yes"}, "fits neither")
	r.refused([]string{"op", "send"}, "op sign")
	assert.Empty(t, r.kms.signed)

	// Nothing follows a tombstone.
	prev := r.head(d).CID
	r.submit(pqKey(t, 1), d, &did.Operation{Type: did.OpTypeTombstone, Prev: &prev})
	r.refused(sign(good), "has been deactivated")
}

// The registry's own rules run before anybody is asked, the reveals' too.
func TestOpSignAfterTheSunset(t *testing.T) {
	r := newRig(t)
	wallet, salt := walletOf(t, 0x11), strings.Repeat("A", 43)
	commit, err := pqcommit.Commit(pqKey(t, 2).DIDKey(), salt)
	require.NoError(t, err)
	d := r.person(wallet, commit)
	r.sunsetIn(time.Second)
	r.wait(time.Minute)

	op := r.next(d)
	assert.ErrorIs(t, r.refused(r.signOp(d, op, "--key-file", keyFilePath(d), "--yes")).err, did.ErrClassicalAfterSunset)
	op.PQReveal = &did.PQReveal{Key: pqKey(t, 2).DIDKey(), Salt: strings.Repeat("B", 43)}
	assert.ErrorIs(t, r.refused(r.signOp(d, op, "--key-file", r.pqFile(2), "--yes")).err, didkey.ErrNonCanonical)
	op.PQReveal.Salt = strings.Repeat("B", 42) + "A"
	assert.ErrorIs(t, r.refused(r.signOp(d, op, "--key-file", r.pqFile(2), "--yes")).err, did.ErrRevealMismatch)
	op.PQReveal.Salt, op.PQCommits = salt, nil
	assert.ErrorIs(t, r.refused(r.signOp(d, op, "--key-file", r.pqFile(2), "--yes")).err, did.ErrNoPQPath)
	op.RotationKeys = []string{pqKey(t, 2).DIDKey()}
	res := r.ok(r.signOp(d, op, "--key-file", r.pqFile(2), "--yes")...)
	shows(t, res.stderr, "Reveals the key that signs now, and the salt that opens the commitment to it\n  "+commit)
	shows(t, res.stderr, "which has passed")
}

// A machine that must not reach the registry signs what follows an operation in a file,
// and is told what nobody has checked.
func TestOpSignOfflineHead(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	genesis := r.file("genesis.json", r.head(d).Operation)
	op := r.next(d)
	op.AlsoKnownAs = []string{"at://a"}
	r.onRequest(func(_ http.ResponseWriter, req *http.Request) bool {
		t.Errorf("the registry was asked for %s", req.URL.Path)
		return false
	})
	offline := func(op *did.Operation, head string, more ...string) []string {
		return append([]string{"op", "sign", "--offline-head", head, "--key-file", r.pqFile(1), "--yes", r.file("op.json", op)}, more...)
	}
	res := r.ok(offline(op, genesis)...)
	for _, want := range []string{"DID        " + d, "which is in " + genesis, "sunset     not known", "NOT CHECKED against the registry, because of --offline-head",
		"is still the DID's latest", "whether the sunset has passed"} {
		shows(t, res.stderr, want)
	}
	showsNot(t, res.stderr, "and whose DID it is")
	signed, err := did.DecodeOperation([]byte(res.stdout))
	require.NoError(t, err)

	r.refused(offline(op, genesis, "--did", "did:dimo:"+strings.Repeat("a", 24)), "is of "+d)
	stray := *op
	stray.Prev = &stray.AlsoKnownAs[0]
	r.refused(offline(&stray, genesis), "the latest one is")
	wrong := *op
	wrong.RotationKeys, wrong.PQReveal = op.RotationKeys, &did.PQReveal{Key: pqKey(t, 1).DIDKey(), Salt: strings.Repeat("A", 43)}
	assert.ErrorIs(t, r.refused(offline(&wrong, genesis), "cannot be known").err, did.ErrRevealBeforeSunset)
	first := person(pqKey(t, 1).DIDKey())
	r.refused(offline(first, genesis), "makes a DID")
	dead := r.file("dead.json", did.Operation{Type: did.OpTypeTombstone, Prev: op.Prev})
	r.refused(offline(op, dead), "nothing can follow it")

	// Past the genesis the file does not say whose operation it is.
	r.onRequest(nil)
	_, err = client.New(r.url).Submit(context.Background(), d, signed)
	require.NoError(t, err)
	second, next := r.file("second.json", r.head(d).Operation), r.next(d)
	next.RotationKeys = []string{pqKey(t, 2).DIDKey(), pqKey(t, 3).DIDKey()}
	res = r.ok(offline(next, second)...)
	shows(t, res.stderr, "DID        not known")
	shows(t, res.stderr, "and whose DID it is")
	shows(t, r.ok(offline(next, second, "--did", d)...).stderr, d+", as you say")

	// Nor in what era a car is. The rules still run on what there is.
	car, _ := r.car(pqKey(t, 1), d)
	r.submit(pqKey(t, 1), car, r.next(car))
	at := r.now().Format(time.RFC3339)
	sale := &did.Operation{Type: did.OpTypeTransfer, RotationKeys: []string{pqKey(t, 4).DIDKey()}, AlsoKnownAs: []string{}, Services: map[string]did.Service{},
		ControlCommitment: commitTo(t, opening(d, 1, 2)), EffectiveAt: &at, Prev: &r.head(car).CID}
	carHead := r.file("car.json", r.head(car).Operation)
	res = r.ok(offline(sale, carHead)...)
	shows(t, res.stderr, "starts a new era")
	res = r.ok(offline(sale, carHead, "--opening-file", r.file("sale.json", opening(d, 1, 2)))...)
	shows(t, res.stderr, signui.Quote(d)+", of a class that nobody has looked up")
	sale.RotationKeys = []string{pqKey(t, 1).DIDKey()}
	assert.ErrorIs(t, r.refused(offline(sale, carHead)).err, did.ErrTransferKeepsKeys)

	// Whether the controller is locked is a question for the registry, so nobody has
	// answered it.
	open, known := r.car(walletOf(t, 0x11), d)
	lock := r.next(open)
	lock.RotationKeys = []string{pqKey(t, 1).DIDKey(), pqKey(t, 1).DIDKey()}
	res = r.ok("op", "sign", "--offline-head", r.file("open.json", r.head(open).Operation), "--key-file", keyFilePath(open),
		"--opening-file", r.file("known.json", known), "--yes", r.file("lock.json", lock))
	shows(t, res.stderr, "nobody has checked that the car's controller is locked. A locked car")
	shows(t, res.stderr, "The controller is "+signui.Quote(d))
	showsNot(t, res.stderr, "the car's controller is not locked")
	shows(t, res.stderr, "one rotation key is left", "the same key twice is one key")
}

// An organization can make its DID with a key in its own KMS from the start.
func TestOpSignOfAGenesis(t *testing.T) {
	r := newRig(t)
	op := person(pqKey(t, 1).DIDKey())
	path := r.file("genesis.json", unsignedJSON(t, op))
	res := r.ok("op", "sign", "--kms-key", r.kmsKey(1), "--yes", path)
	signed, err := did.DecodeOperation([]byte(res.stdout))
	require.NoError(t, err)
	d, err := did.DeriveFromGenesis(signed)
	require.NoError(t, err)
	shows(t, res.stderr, "DID        "+d)
	shows(t, res.stderr, "makes the DID")
	showsNot(t, res.stderr, "this locks the DID", "there was nothing to lock")
	shows(t, res.stderr, "one rotation key is left")
	_, err = client.New(r.url).Submit(context.Background(), d, signed)
	require.NoError(t, err)

	r.refused([]string{"op", "sign", "--kms-key", r.kmsKey(1), "--yes", path}, "which exists")

	// A car that is locked from the start depends on its controller as any other does.
	classical := r.person(walletOf(t, 0x11))
	car := &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{pqKey(t, 1).DIDKey(), pqKey(t, 2).DIDKey()}, AlsoKnownAs: []string{},
		Services: map[string]did.Service{}, ControlCommitment: commitTo(t, opening(classical, 0, 1))}
	args := []string{"op", "sign", "--kms-key", r.kmsKey(1), "--yes", r.file("car.json", unsignedJSON(t, car))}
	res = r.ok(args...)
	for _, want := range []string{"this sets who controls the car. The commitment hides who the controller is", "nobody has checked that the car's controller is locked"} {
		shows(t, res.stderr, want)
	}
	res = r.ok(append(args, "--opening-file", r.file("o.json", opening(classical, 0, 1)))...)
	for _, want := range []string{"By your opening the controller is then " + signui.Quote(classical), "the car's controller is not locked", "class C (classical), says the directory"} {
		shows(t, res.stderr, want)
	}
	showsNot(t, res.stderr, "The commitment hides who")
	r.refused([]string{"op", "sign", "--kms-key", r.kmsKey(1), "--yes", "--did", "did:dimo:" + strings.Repeat("a", 24), path}, "not did:dimo:aaa")
	foreign := person(pqKey(t, 2).DIDKey())
	foreign.Network = "const1"
	assert.ErrorIs(t, r.refused([]string{"op", "sign", "--kms-key", r.kmsKey(2), "--yes", r.file("foreign.json", foreign)}).err, did.ErrNetwork)
}

// Each thing that a person could miss, and regret.
func TestOpSignWarns(t *testing.T) {
	const (
		classical = byte(0x11)
		signer    = byte(1)
	)
	type world struct {
		*rig
		c, k, l string // people of each class
		car     string // locked to pqKey(1), of l
	}
	setup := func(t *testing.T) *world {
		w := &world{rig: newRig(t)}
		commit, err := pqcommit.Commit(pqKey(t, 9).DIDKey(), strings.Repeat("A", 43))
		require.NoError(t, err)
		w.c, w.k, w.l = w.person(walletOf(t, classical)), w.person(walletOf(t, 0x12), commit), w.lockedPerson(pqKey(t, signer))
		w.car, _ = w.rig.car(pqKey(t, signer), w.l)
		return w
	}
	after := func(w *world) { w.sunsetIn(time.Second); w.wait(time.Minute) }
	at := func(w *world) *string { s := w.now().Format(time.RFC3339); return &s }

	for name, c := range map[string]struct {
		late   bool
		sunset time.Duration // when it comes, 0 for never
		op     func(w *world) (string, *did.Operation)
		args   func(w *world) []string
		want   []string
		absent []string
	}{
		"L to C": {op: func(w *world) (string, *did.Operation) {
			op := w.next(w.l)
			op.RotationKeys = []string{walletOf(t, classical).DIDKey()}
			return w.l, op
		}, want: []string{"it goes from class L to C", "without a post-quantum key and without a commitment"}},
		"L to K": {op: func(w *world) (string, *did.Operation) {
			op := w.next(w.l)
			op.RotationKeys, op.PQCommits = []string{walletOf(t, classical).DIDKey()}, w.head(w.k).Operation.PQCommits
			return w.l, op
		}, want: []string{"it goes from class L to K. A classical key can change it again", "Each one that is\nadded must be yours"},
			absent: []string{"without a post-quantum key"}},
		"a tombstone": {op: func(w *world) (string, *did.Operation) {
			prev := w.head(w.l).CID
			return w.l, &did.Operation{Type: did.OpTypeTombstone, Prev: &prev}
		}, want: []string{"deactivates the DID for good", "L (locked) -> T (deactivated)"}, absent: []string{"unlocks", "takes a rotation key away"}},
		"a hard delete": {op: func(w *world) (string, *did.Operation) {
			prev := w.head(w.car).CID
			return w.car, &did.Operation{Type: did.OpTypeTombstone, Prev: &prev, EffectiveAt: at(w),
				Services: map[string]did.Service{control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: control.DeleteModeHard}}}
		}, want: []string{"deactivates the DID for good", "it is a hard delete", `"hard"`, "takes this operation only until"}},
		"a move": {op: func(w *world) (string, *did.Operation) {
			op := w.next(w.car)
			op.Type, op.EffectiveAt, op.ControlCommitment = did.OpTypeMove, at(w), commitTo(t, opening(w.k, 0, 7))
			return w.car, op
		}, want: []string{"hands era 0 of the car to another controller", "this changes who controls the car", "The commitment hides who"},
			absent: []string{"takes a rotation key away"}},
		"a move, with the new opening": {op: func(w *world) (string, *did.Operation) {
			op := w.next(w.car)
			op.Type, op.EffectiveAt, op.ControlCommitment = did.OpTypeMove, at(w), commitTo(t, opening(w.k, 0, 7))
			return w.car, op
		}, args: func(w *world) []string { return []string{"--opening-file", w.file("o.json", opening(w.k, 0, 7))} },
			want: []string{`By your opening the controller is then "did:dimo:`}, absent: []string{"The commitment hides who"}},
		"a revocation": {op: func(w *world) (string, *did.Operation) {
			op := w.next(w.car)
			since := w.now().Add(-time.Hour).Format(time.RFC3339)
			op.Type, op.EffectiveAt, op.RevokeSince, op.ControlCommitment = did.OpTypeRevokeSince, at(w), &since, commitTo(t, opening(w.l, 1, 7))
			return w.car, op
		}, want: []string{"ends era 0 and starts era 1", "what was granted since 2027-03-01T11:00:00Z", "replaces the car's control commitment"}},

		// A car set back to classical keys after the sunset has only its controller left.
		"a car unlocked late, its controller C": {late: true, op: func(w *world) (string, *did.Operation) {
			op := w.next(w.car)
			op.Type, op.EffectiveAt, op.ControlCommitment = did.OpTypeMove, at(w), commitTo(t, opening(w.c, 0, 7))
			op.RotationKeys = []string{walletOf(t, classical).DIDKey()}
			return w.car, op
		}, args: func(w *world) []string { return []string{"--opening-file", w.file("o.json", opening(w.c, 0, 7))} },
			want: []string{"it goes from class L to K", "nobody could ever change this car again", "class C (classical)"}},
		"a car unlocked late, its controller unknown": {late: true, op: func(w *world) (string, *did.Operation) {
			op := w.next(w.car)
			op.RotationKeys = []string{walletOf(t, classical).DIDKey()}
			return w.car, op
		}, want: []string{"the controller's class can't be checked", "--opening-file"}},
		"a car unlocked late, its controller L": {late: true, op: func(w *world) (string, *did.Operation) {
			op := w.next(w.car)
			op.RotationKeys = []string{walletOf(t, classical).DIDKey()}
			return w.car, op
		}, args: func(w *world) []string { return []string{"--opening-file", w.file("o.json", opening(w.l, 0, 0x5a))} },
			want: []string{"only the post-quantum keys of its controller can"}, absent: []string{"nobody has checked", "ever change this car"}},
		"a car unlocked late, its controller K": {late: true, op: func(w *world) (string, *did.Operation) {
			op := w.next(w.car)
			op.Type, op.EffectiveAt, op.ControlCommitment = did.OpTypeMove, at(w), commitTo(t, opening(w.k, 0, 7))
			op.RotationKeys = []string{walletOf(t, classical).DIDKey()}
			return w.car, op
		}, args: func(w *world) []string { return []string{"--opening-file", w.file("o.json", opening(w.k, 0, 7))} },
			want: []string{"only once it has revealed a post-quantum key"}, absent: []string{"ever change this car"}},
		// A car can't be changed by classical keys from a sunset on that is set already.
		"a car unlocked before a sunset that is set, its controller C": {sunset: time.Hour, op: func(w *world) (string, *did.Operation) {
			op := w.next(w.car)
			op.Type, op.EffectiveAt, op.ControlCommitment = did.OpTypeMove, at(w), commitTo(t, opening(w.c, 0, 7))
			op.RotationKeys = []string{walletOf(t, classical).DIDKey()}
			return w.car, op
		}, args: func(w *world) []string { return []string{"--opening-file", w.file("o.json", opening(w.c, 0, 7))} },
			want: []string{"nobody could ever change this car again. The sunset is at 2027-03-01T13:00:00Z. From then on only the car's controller",
				"until the sunset at 2027-03-01T13:00:00Z. After that its classical keys can change nothing"}},
		"a car unlocked before a sunset that is set, its controller unknown": {sunset: time.Hour, op: func(w *world) (string, *did.Operation) {
			op := w.next(w.car)
			op.RotationKeys = []string{walletOf(t, classical).DIDKey()}
			return w.car, op
		}, want: []string{"the sunset is at 2027-03-01T13:00:00Z", "the controller's class can't be checked"}, absent: []string{"nobody could ever"}},
		"a person's tombstone": {op: func(w *world) (string, *did.Operation) {
			prev := w.head(w.l).CID
			return w.l, &did.Operation{Type: did.OpTypeTombstone, Prev: &prev}
		}, want: []string{"if the DID controls cars, nobody can act for them through it after this"}},
		"a car's tombstone": {op: func(w *world) (string, *did.Operation) {
			prev := w.head(w.car).CID
			return w.car, &did.Operation{Type: did.OpTypeTombstone, Prev: &prev, EffectiveAt: at(w), Services: map[string]did.Service{}}
		}, want: []string{"deactivates the DID for good"}, absent: []string{"if the DID controls cars"}},
		"a car unlocked in time": {op: func(w *world) (string, *did.Operation) {
			op := w.next(w.car)
			op.RotationKeys = []string{walletOf(t, classical).DIDKey()}
			return w.car, op
		}, want: []string{"A classical key can change it again"}, absent: []string{"nobody has checked"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := setup(t)
			if c.late {
				after(w)
			}
			if c.sunset > 0 {
				w.sunsetIn(c.sunset)
			}
			d, op := c.op(w)
			args := w.signOp(d, op, "--key-file", w.pqFile(signer), "--yes")
			if c.args != nil {
				args = append(args, c.args(w)...)
			}
			shown := w.ok(args...).stderr
			for _, want := range c.want {
				shows(t, shown, want)
			}
			for _, absent := range c.absent {
				showsNot(t, shown, absent)
			}
		})
	}
}

// That nobody can say whether the sunset has passed is not that it has not. A car that is
// set back to classical keys may be lost, and that can't be undone.
func TestOpSignWarnsWhenTheSunsetIsUnknown(t *testing.T) {
	r := newRig(t)
	classical, locked := r.person(walletOf(t, 0x11)), r.lockedPerson(pqKey(t, 1))
	r.sunsetIn(time.Second)
	custody := byte(100)
	unlock := func(controller string) (string, *did.Operation, string) {
		custody++
		car, _ := r.car(pqKey(t, custody), locked)
		op := r.next(car)
		at, o := r.now().Format(time.RFC3339), opening(controller, 0, 7)
		op.Type, op.EffectiveAt, op.ControlCommitment = did.OpTypeMove, &at, commitTo(t, o)
		op.RotationKeys = []string{walletOf(t, 0x11).DIDKey()}
		return car, op, r.file("opening-"+controller[9:]+".json", o)
	}
	r.wait(time.Minute)
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		if req.URL.Path == "/health" {
			_ = json.NewEncoder(w).Encode(map[string]string{"network": did.NetworkProd, "pqSunset": "unknown"})
		}
		return req.URL.Path == "/health"
	})
	for _, offline := range []bool{false, true} {
		sign := func(controller string, withOpening bool) string {
			car, op, file := unlock(controller)
			args := []string{"op", "sign", "--did", car, "--key-file", r.pqFile(custody), "--yes", r.file("op.json", op)}
			if withOpening {
				args = append(args, "--opening-file", file)
			}
			if offline {
				args = append(args, "--offline-head", r.file("head.json", r.head(car).Operation))
			}
			return strings.Join(strings.Fields(r.ok(args...).stderr), " ")
		}
		for _, shown := range []string{sign(classical, true), sign(classical, false), sign(locked, true)} {
			shows(t, shown, "it goes from class L to K")
			showsNot(t, shown, "A classical key can change it again, until the sunset", "nobody knows that")
			shows(t, shown, "If the sunset has passed", "offline: %v", offline)
		}
		assert.Contains(t, sign(classical, false), "nobody can ever change this car again", "offline: %v", offline)
		if offline { // Nobody has looked up the controller's class either.
			assert.Contains(t, sign(classical, true), "nobody can ever change this car again")
		} else {
			assert.Contains(t, sign(classical, true), "nobody could ever change this car again")
		}
	}
}

// What a car depends on is its controller. An operation that gives it another one is
// warned about as one that changes the car's own keys is, also where the car's class stays.
func TestOpSignWarnsOfTheNewController(t *testing.T) {
	r := newRig(t)
	commit, err := pqcommit.Commit(pqKey(t, 9).DIDKey(), strings.Repeat("A", 43))
	require.NoError(t, err)
	c, k, l := r.person(walletOf(t, 0x11)), r.person(walletOf(t, 0x12), commit), r.lockedPerson(pqKey(t, 1))
	custody := walletOf(t, 0x21)
	classical, wasC := r.car(custody, l)
	ofC, _ := r.car(custody, c)
	locked, _ := r.car(pqKey(t, 2), l)
	lockedOfC, _ := r.car(pqKey(t, 4), c)
	r.sunsetIn(time.Hour)

	const (
		stranded  = "nobody could ever change this car again"
		unchecked = "the new controller's class can't be checked"
		notLocked = "the car's controller is not locked"
		whoever   = "nobody has checked that the car's controller is locked"
	)
	none := []string{stranded, unchecked, "nobody can ever change this car again", "only the car's controller can change"}
	for name, tc := range map[string]struct {
		car, typ, to string
		opening      bool // of the new commitment
		want, absent []string
	}{
		"K to K, a transfer to a controller C":      {classical, did.OpTypeTransfer, c, true, []string{stranded, "class C (classical)"}, []string{unchecked}},
		"K to K, a move to a controller C":          {classical, did.OpTypeMove, c, true, []string{stranded, "class C (classical)"}, []string{unchecked}},
		"K to K, a transfer to a controller K":      {classical, did.OpTypeTransfer, k, true, []string{"only once it has revealed a post-quantum key"}, []string{stranded, unchecked}},
		"K to K, a transfer to a controller L":      {classical, did.OpTypeTransfer, l, true, nil, none},
		"K to K, a transfer to nobody knows whom":   {classical, did.OpTypeTransfer, c, false, []string{unchecked, "nobody can ever change this car again"}, []string{stranded}},
		"K to K, a move to nobody knows whom":       {classical, did.OpTypeMove, c, false, []string{unchecked}, []string{stranded}},
		"K to K, a revocation, the same controller": {ofC, did.OpTypeRevokeSince, c, true, nil, none},
		"K to K, a revocation that names another":   {classical, did.OpTypeRevokeSince, c, true, []string{stranded}, []string{unchecked}},
		"K to K, a revocation, no opening":          {ofC, did.OpTypeRevokeSince, c, false, []string{unchecked}, []string{stranded}},
		"K to K, an update":                         {classical, did.OpTypeCreate, "", false, nil, none},
		"L to L, a transfer to a controller C":      {locked, did.OpTypeTransfer, c, true, []string{notLocked}, []string{whoever}},
		"L to L, a move to a controller K":          {locked, did.OpTypeMove, k, true, []string{notLocked}, []string{whoever}},
		"L to L, a transfer to nobody knows whom":   {locked, did.OpTypeTransfer, c, false, []string{whoever}, []string{notLocked}},
		"L to L, a transfer to a controller L":      {locked, did.OpTypeTransfer, l, true, nil, []string{notLocked, whoever}},
		"L to L, an update":                         {locked, did.OpTypeCreate, "", false, nil, []string{notLocked, whoever}},
		"L to L, an update, the controller C":       {lockedOfC, did.OpTypeCreate, "", false, nil, []string{notLocked, whoever}},
	} {
		t.Run(name, func(t *testing.T) {
			// What dimocli keeps of a car is the opening of its present era.
			for car, controller := range map[string]string{classical: l, ofC: c, locked: l, lockedOfC: c} {
				o := wasC
				o.Controller = controller
				require.NoError(t, SaveOpening(car, o))
			}
			op := r.next(tc.car)
			at, era := r.now().Format(time.RFC3339), uint64(1)
			if tc.typ == did.OpTypeMove {
				era = 0
			}
			o := opening(tc.to, era, 7)
			if tc.typ != did.OpTypeCreate {
				op.Type, op.EffectiveAt, op.ControlCommitment = tc.typ, &at, commitTo(t, o)
			}
			if tc.typ == did.OpTypeTransfer { // The seller keeps no key.
				op.RotationKeys = []string{walletOf(t, 0x31).DIDKey()}
				if tc.car == locked {
					op.RotationKeys = []string{pqKey(t, 3).DIDKey()}
				}
			}
			if tc.typ == did.OpTypeRevokeSince {
				op.RevokeSince = &[]string{r.now().Add(-time.Minute).Format(time.RFC3339)}[0]
			}
			if tc.typ == did.OpTypeCreate {
				op.AlsoKnownAs = []string{"at://new"}
			}
			key := keyFilePath(tc.car)
			switch tc.car {
			case locked:
				key = r.pqFile(2)
			case lockedOfC:
				key = r.pqFile(4)
			}
			args := r.signOp(tc.car, op, "--key-file", key, "--yes")
			if tc.opening {
				args = append(args, "--opening-file", r.file("new.json", o))
			}
			for _, unknown := range []bool{false, true} {
				if unknown {
					r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
						if req.URL.Path == "/health" {
							_ = json.NewEncoder(w).Encode(map[string]string{"network": did.NetworkProd, "pqSunset": "unknown"})
						}
						return req.URL.Path == "/health"
					})
					defer r.onRequest(nil)
				}
				res := r.ok(args...)
				for _, want := range tc.want {
					shows(t, res.stderr, want, "unknown: %v", unknown)
				}
				for _, absent := range tc.absent {
					showsNot(t, res.stderr, absent, "unknown: %v", unknown)
				}
			}
		})
	}
}

// dimocli's own record is a help beside an --opening-file, and never stands in for it.
func TestOpSignWithBothOpenings(t *testing.T) {
	r := newRig(t)
	c := r.person(walletOf(t, 0x11))
	car, was := r.car(walletOf(t, 0x21), c)
	require.NoError(t, SaveOpening(car, was))
	r.sunsetIn(time.Hour)
	op := r.next(car)
	at, since, is := r.now().Format(time.RFC3339), r.now().Add(-time.Minute).Format(time.RFC3339), opening(c, 1, 7)
	op.Type, op.EffectiveAt, op.RevokeSince, op.ControlCommitment = did.OpTypeRevokeSince, &at, &since, commitTo(t, is)
	sign := func(o control.Opening) []string {
		return r.signOp(car, op, "--key-file", keyFilePath(car), "--yes", "--opening-file", r.file("o.json", o))
	}
	const stranded = "nobody could ever change this car again"
	shown := r.ok(sign(is)...).stderr
	showsNot(t, shown, stranded, "the controller is the one it was")
	shows(t, shown, "to "+signui.Quote(c)+", class C (classical), says the directory adds", "both are shown")
	r.refused(sign(opening(c, 1, 8)), "fits neither the control commitment that the car has nor the one it gets")

	require.NoError(t, os.WriteFile(openingFilePath(car), []byte("{"), 0o600))
	shows(t, r.ok(sign(is)...).stderr, stranded)
}

// Whoever writes the operation chooses its strings, and must not choose what the
// terminal shows. rig.run checks that of every text in these tests.
func TestOpSignQuotesWhatItShows(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	op := r.next(d)
	op.AlsoKnownAs = []string{signuitest.Hostile, "at://\u0430", "\U0001f697"} // a Cyrillic a, a car
	op.Services = map[string]did.Service{"x": {Type: signuitest.Hostile, Endpoint: signuitest.Hostile}}
	res := r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes")...)
	assert.Equal(t, 3, strings.Count(res.stderr, `"`+signuitest.Shown+`"`))
	shows(t, res.stderr, `"at://\u0430"`)
	shows(t, res.stderr, `"\U0001f697"`)
	signed, err := did.DecodeOperation([]byte(res.stdout))
	require.NoError(t, err)
	assert.Equal(t, op.AlsoKnownAs, signed.AlsoKnownAs, "what is signed is the text itself")
	assert.Equal(t, op.Services, signed.Services)

	// Where the rules refuse a text, the refusal quotes it.
	for name, edit := range map[string]func(op *did.Operation){
		"type":           func(op *did.Operation) { op.Type = signuitest.Hostile },
		"network":        func(op *did.Operation) { op.Network = signuitest.Hostile },
		"prev":           func(op *did.Operation) { op.Prev = &[]string{signuitest.Hostile}[0] },
		"a rotation key": func(op *did.Operation) { op.RotationKeys = []string{signuitest.Hostile} },
		"a method id": func(op *did.Operation) {
			op.VerificationMethods = map[string]string{signuitest.Hostile: pqKey(t, 1).DIDKey()}
		},
		"a method's key": func(op *did.Operation) { op.VerificationMethods = map[string]string{"x": signuitest.Hostile} },
		"a service id": func(op *did.Operation) {
			op.Services = map[string]did.Service{signuitest.Hostile: {Type: "x", Endpoint: "x"}}
		},
		"an app profile": func(op *did.Operation) {
			op.Services = map[string]did.Service{"dimo_app": {Type: "DimoAppProfile", Endpoint: signuitest.Hostile}}
		},
		"a commitment":       func(op *did.Operation) { op.PQCommits = []string{signuitest.Hostile} },
		"control commitment": func(op *did.Operation) { op.ControlCommitment = &[]string{signuitest.Hostile}[0] },
		"effectiveAt":        func(op *did.Operation) { op.EffectiveAt = &[]string{signuitest.Hostile}[0] },
		"revokeSince":        func(op *did.Operation) { op.RevokeSince = &[]string{signuitest.Hostile}[0] },
		"pqReveal": func(op *did.Operation) {
			op.PQReveal = &did.PQReveal{Key: signuitest.Hostile, Salt: signuitest.Hostile}
		},
		"controlReveal": func(op *did.Operation) {
			op.ControlReveal = &did.ControlReveal{Controller: signuitest.Hostile, ControllerHead: signuitest.Hostile, Salt: signuitest.Hostile}
		},
	} {
		bad := r.next(d)
		edit(bad)
		res := r.refused(r.signOp(d, bad, "--key-file", r.pqFile(1), "--yes"))
		assert.NotContains(t, res.err.Error(), "FORGED \u202e", name)
	}
	r.refused([]string{"op", "sign", "--did", d, "--key-file", r.pqFile(1), r.file("field.json", `{"\u001b[2J\nFORGED":1}`)}, `\x1b[2J\nFORGED`)
	r.refused([]string{"op", "sign", "--did", signuitest.Hostile, "--key-file", r.pqFile(1), r.file("op.json", op)}, "is no did:dimo DID")
}

// The state in an --offline-head file is the word of whoever wrote it, and no rule has
// looked at its strings. A directory can't show such a state: its log has to pass the
// rules, and the refusal quotes what does not.
func TestOpSignQuotesTheState(t *testing.T) {
	r := newRig(t)
	wallet := walletOf(t, 0x11)
	sign := func(t *testing.T, genesis *did.Operation, key string) {
		optest.Sign(t, wallet, genesis)
		d, err := did.DeriveFromGenesis(genesis)
		require.NoError(t, err)
		cid, err := did.ComputeCID(genesis)
		require.NoError(t, err)
		op := &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{pqKey(t, 1).DIDKey(), pqKey(t, 2).DIDKey()}, AlsoKnownAs: []string{},
			VerificationMethods: map[string]string{"signing": pqKey(t, 1).DIDKey()}, Services: map[string]did.Service{}, Prev: &cid}
		if genesis.ControlCommitment != nil {
			at := r.now().Format(time.RFC3339)
			op.Type, op.EffectiveAt, op.ControlCommitment, op.VerificationMethods = did.OpTypeTransfer, &at, commitTo(t, opening(d, 1, 1)), nil
		}
		shown := r.ok("op", "sign", "--key-file", key, "--yes", "--offline-head", r.file("head.json", genesis), r.file("op.json", op)).stderr
		for _, want := range []string{`removes #"` + signuitest.Shown + `"`, `removes #"` + signuitest.Shown + `" "` + signuitest.Shown + `" "` + signuitest.Shown + `"`,
			`removes "` + signuitest.Shown + `"`} {
			shows(t, shown, want)
		}
		if genesis.ControlCommitment == nil {
			shows(t, shown, `no valid key, "a\x1b[2J`, "a key")
		}

		r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
			switch {
			case strings.HasSuffix(req.URL.Path, "/log/audit"):
				_ = json.NewEncoder(w).Encode([]did.OpLine{{DID: d, CID: signuitest.Hostile, Operation: *genesis, CreatedAt: did.FormatCreatedAt(r.now())}})
			case strings.HasSuffix(req.URL.Path, "/data"):
				_ = json.NewEncoder(w).Encode(map[string]string{"cid": cid})
			default:
				return false
			}
			return true
		})
		defer r.onRequest(nil)
		r.refused([]string{"op", "sign", "--key-file", key, "--yes", "--did", d, r.file("op.json", op)}, "Operation 1 breaks its rules")
	}
	key := r.path("wallet.json")
	require.NoError(t, writeKey(key, "", wallet.key))
	odd := map[string]did.Service{signuitest.Hostile: {Type: signuitest.Hostile, Endpoint: signuitest.Hostile}}
	sign(t, &did.Operation{Type: did.OpTypeCreate, Network: did.NetworkProd, RotationKeys: []string{wallet.DIDKey()}, AlsoKnownAs: []string{signuitest.Hostile},
		VerificationMethods: map[string]string{signuitest.Hostile: signuitest.Hostile}, Services: odd, PQCommits: []string{signuitest.Hostile}}, key)
	sign(t, &did.Operation{Type: did.OpTypeCreate, Network: did.NetworkProd, RotationKeys: []string{wallet.DIDKey()}, AlsoKnownAs: []string{signuitest.Hostile},
		VerificationMethods: map[string]string{signuitest.Hostile: wallet.DIDKey()}, Services: odd, ControlCommitment: &[]string{signuitest.Hostile}[0]}, key)
}

// A text can draw rows of its own without a single odd character: it is long, and the
// terminal breaks it where the writer of it has worked out.
func TestOpSignPaddedTextDrawsNoRows(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	mine, foreign := signui.DescribeKey(pqKey(t, 1).DIDKey()), signui.DescribeKey(pqKey(t, 66).DIDKey())
	screen := []string{"The operation", "  type       plc_operation: an update", "Rotation keys, which can change the DID", "  keeps    " + mine}
	for len(screen) < 45 {
		screen = append(screen, "")
	}
	for _, width := range []int{80, 100} {
		for name, edit := range map[string]func(op *did.Operation, text string){
			"an alias": func(op *did.Operation, text string) { op.AlsoKnownAs = []string{text} },
			"a service": func(op *did.Operation, text string) {
				op.Services = map[string]did.Service{"x": {Type: text, Endpoint: text}}
			},
		} {
			for _, text := range []string{signuitest.Padded(width, 12, screen...), signuitest.Flood} {
				op := r.next(d)
				op.RotationKeys = append(op.RotationKeys, pqKey(t, 66).DIDKey())
				edit(op, text)
				res := r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes")...)
				rows := signuitest.Rows(res.stderr, width)
				last := slices.IndexFunc(rows, func(row string) bool { return strings.Contains(row, "FORGED") || strings.Contains(row, "@@@") })
				for i, row := range rows {
					if strings.Contains(row, "FORGED") || strings.Contains(row, "@@@") {
						last = i
					}
				}
				after := strings.Join(rows[last+1:], "\n")
				shows(t, after, foreign, "%s, %d columns: the key that is added stands after the text", name, width)
				shows(t, after, "WARNING: ", "that a text is cut is said there too")
				shows(t, after, " cut ")
				shows(t, res.stderr, fmt.Sprintf("of %d characters", len(text)))
				signed, err := did.DecodeOperation([]byte(res.stdout))
				require.NoError(t, err)
				assert.Equal(t, op.AlsoKnownAs, signed.AlsoKnownAs, "it is signed whole")
			}
		}
	}
}

// The order of a list and equal entries in it are a part of what is signed.
func TestOpSignShowsOrderAndEqualEntries(t *testing.T) {
	r := newRig(t)
	genesis := person(pqKey(t, 1).DIDKey())
	genesis.RotationKeys = append(genesis.RotationKeys, pqKey(t, 2).DIDKey())
	genesis.AlsoKnownAs = []string{"at://a", "at://a", "at://b", "at://c"}
	d := r.submit(pqKey(t, 1), "", genesis)
	one, two := signui.DescribeKey(pqKey(t, 1).DIDKey()), signui.DescribeKey(pqKey(t, 2).DIDKey())
	three, describe := pqKey(t, 3).DIDKey(), signui.DescribeKey
	const nothing = "this operation changes nothing"
	const goesBy = "           is the first one now"
	for name, c := range map[string]struct {
		edit         func(op *did.Operation)
		want, absent []string
	}{
		"nothing": {func(*did.Operation) {}, []string{nothing}, []string{"the order changes", "once more", "removes", "adds"}},
		"the rotation keys the other way round": {func(op *did.Operation) { slices.Reverse(op.RotationKeys) },
			[]string{"Rotation keys, which can change the DID\n  the order changes\n  first    " + two + "\n" + goesBy + "\n  keeps    " + two + "\n  keeps    " + one, "once more"}, []string{nothing}},
		"a key in front": {func(op *did.Operation) { op.RotationKeys = append([]string{three}, op.RotationKeys...) },
			[]string{"Rotation keys, which can change the DID\n  adds     " + describe(three) + "\n  first    " + describe(three) + "\n" + goesBy + "\n  keeps    " + one,
				"expect.\nRotation keys, which can change the DID\n  adds     " + describe(three) + "\n  first    " + describe(three) + "\n" + goesBy + "\n"}, []string{nothing, "the order changes"}},
		"a key at the end": {func(op *did.Operation) { op.RotationKeys = append(op.RotationKeys, three) },
			[]string{"adds     " + describe(three)}, []string{nothing, "first "}},
		"the first one goes": {func(op *did.Operation) { op.RotationKeys = []string{op.RotationKeys[1], three} },
			[]string{"  first    " + two + "\n" + goesBy + "\n"}, []string{nothing}},
		"classical keys": {func(op *did.Operation) {
			op.RotationKeys = []string{walletOf(t, 0x11).DIDKey(), walletOf(t, 0x12).DIDKey()}
		}, []string{"  first    " + describe(walletOf(t, 0x11).DIDKey()) + "\n" + goesBy + ", and dimocli rotate goes by the first\n"}, []string{nothing}},
		"one is left": {func(op *did.Operation) { op.RotationKeys = op.RotationKeys[1:] }, []string{"removes  " + one, "keeps    " + two}, []string{nothing, "first "}},
		"names in another order": {func(op *did.Operation) { op.AlsoKnownAs = []string{"at://a", "at://a", "at://c", "at://b"} },
			[]string{"Also known as\n  the order changes"}, []string{nothing, "once more"}},
		"one of two": {func(op *did.Operation) { op.AlsoKnownAs = op.AlsoKnownAs[1:] },
			[]string{"changes  \"at://a\"\n           one of two equal entries goes"}, []string{nothing, "the order changes"}},
		"both of two": {func(op *did.Operation) { op.AlsoKnownAs = op.AlsoKnownAs[2:] }, []string{`removes  "at://a"`}, []string{nothing, "one of two"}},
		"one more of two": {func(op *did.Operation) { op.AlsoKnownAs = append(op.AlsoKnownAs, "at://a") },
			[]string{"it was there 2 times, and is then there 3 times"}, []string{nothing, "the order changes"}},
		"twice": {func(op *did.Operation) { op.AlsoKnownAs = append(op.AlsoKnownAs, "at://d", "at://d") }, []string{"adds     \"at://d\"\n           2 times"}, []string{nothing}},
		"two that look the same once they are cut": {func(op *did.Operation) {
			op.AlsoKnownAs = append(op.AlsoKnownAs, signuitest.Flood+"1", signuitest.Flood+"2")
		}, []string{"not all of what you sign is shown"}, []string{"2 times"}},
	} {
		t.Run(name, func(t *testing.T) {
			op := r.next(d)
			op.AlsoKnownAs, op.RotationKeys = slices.Clone(op.AlsoKnownAs), slices.Clone(op.RotationKeys)
			c.edit(op)
			res := r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes")...)
			for _, want := range c.want {
				assert.Contains(t, res.stderr, want)
			}
			for _, absent := range c.absent {
				assert.NotContains(t, res.stderr, absent)
			}
		})
	}
}

// A list can be as long as an operation has room for, and what changes the DID stands
// after all of it.
func TestOpSignOfManyEntries(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	op := r.next(d)
	op.RotationKeys = append(op.RotationKeys, pqKey(t, 2).DIDKey())
	for i := range 5000 {
		op.AlsoKnownAs = append(op.AlsoKnownAs, fmt.Sprint(i))
	}
	shown := r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes")...).stderr
	assert.Contains(t, shown, "  adds     4968 more, which are not shown\n")
	assert.Contains(t, shown, "WARNING: not all of what you sign is shown.")
	assert.Less(t, strings.Count(shown, "\n"), 100)
	rows := strings.Split(strings.TrimSpace(shown), "\n")
	assert.Equal(t, "  adds     "+signui.DescribeKey(pqKey(t, 2).DIDKey()), rows[len(rows)-3], "the last row before the answer")
}

// However many services an operation adds, those that mean something are in view, and those
// that only look as if they did come after them.
func TestOpSignShowsServicesWithAMeaningFirst(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	op := r.next(d)
	op.Services = map[string]did.Service{"dimo_app": {Type: app.ServiceType, Endpoint: "Shop"}, OrgHostServiceID: {Type: OrgHostServiceType, Endpoint: "https://h.example"},
		"dimo_redirect_10": {Type: app.RedirectServiceType, Endpoint: "https://shop.example/cb"}, "dimo_zz": {Type: "X", Endpoint: "x"}}
	op.Services["dimo_redirect_1"] = did.Service{Type: app.RedirectServiceType, Endpoint: "https://shop.example/cb1"}
	for i := range 40 {
		op.Services[fmt.Sprintf("a%02d", i)] = did.Service{Type: "X", Endpoint: "x"}
	}
	first := "Services\n  adds     #dimo_app  "
	shown := r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes")...).stderr
	assert.Contains(t, shown, first)
	for _, id := range []string{"dimo_org_host", "dimo_redirect_1", "dimo_redirect_10", "dimo_zz", "a00"} {
		assert.Contains(t, shown, "  adds     #"+id+"  ")
	}
	assert.Contains(t, shown, "  adds     13 more, which are not shown\n")

	for i := range 40 {
		op.Services[fmt.Sprintf("dimo_%02d", i)] = did.Service{Type: "X", Endpoint: "x"}
	}
	shown = r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes")...).stderr
	assert.Contains(t, shown, first)
	for _, id := range []string{"dimo_org_host", "dimo_redirect_1", "dimo_redirect_10"} {
		assert.Contains(t, shown, "  adds     #"+id+"  ")
	}
}

// How many operations a DID may have is a setting of the registry, and dimocli does not
// know it. A log that is there already is not too long.
func TestALogLongerThanTheDefaultLimit(t *testing.T) {
	key := pqKey(t, 1)
	genesis := person(key.DIDKey())
	optest.Sign(t, key, genesis)
	d, err := did.DeriveFromGenesis(genesis)
	require.NoError(t, err)
	log := make([]store.OperationRecord, config.DefaultMaxOperationsPerDID+500)
	for i := range log {
		log[i] = store.OperationRecord{DID: d, CID: fmt.Sprint("cid ", i), Operation: *genesis}
	}
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	view := &registryView{network: did.NetworkProd, logs: map[string][]store.OperationRecord{d: log}}
	op := *genesis
	op.Prev = &log[len(log)-1].CID
	op.AlsoKnownAs = []string{"at://new"}
	require.NoError(t, view.preview(context.Background(), d, op.ToUnsigned(), key.DIDKey(), now))
	optest.Sign(t, key, &op)
	require.NoError(t, view.check(context.Background(), d, &op, now))
}

// The keys that go and the keys that come are the last thing before the question, and the
// rotation keys are the last of them.
func TestOpSignEndsWithTheKeysThatChange(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	op := r.next(d)
	op.RotationKeys = []string{pqKey(t, 1).DIDKey(), pqKey(t, 2).DIDKey()}
	op.VerificationMethods = map[string]string{"signing": pqKey(t, 3).DIDKey(), "another": pqKey(t, 4).DIDKey()}
	op.Services = map[string]did.Service{"x": {Type: signuitest.Flood, Endpoint: signuitest.Flood}}
	shown := r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes")...).stderr
	_, last, ok := strings.Cut(shown, "WARNING: the keys that change, once more. Compare each with the one you expect.\n")
	require.True(t, ok)
	var keys []string
	for _, n := range []byte{1, 3, 4, 2} {
		keys = append(keys, signui.DescribeKey(pqKey(t, n).DIDKey()))
	}
	shows(t, last, "Verification methods, which sign in and sign data as the DID removes #signing "+keys[0]+
		" adds #another "+keys[2]+" adds #signing "+keys[1]+
		" Rotation keys, which can change the DID adds "+keys[3]+" Signed. Nothing was submitted.")
	assert.Less(t, strings.LastIndex(shown, "@"), strings.Index(shown, "once more"))
}

// Two cars that name each other as controller would be read for ever.
func TestOpSignReadsNoLogsInACircle(t *testing.T) {
	r := newRig(t)
	log := map[string][]did.OpLine{}
	var cars []string
	for n := byte(1); n <= 2; n++ {
		d, _ := r.car(pqKey(t, n), "did:dimo:"+strings.Repeat("a", 24))
		cars, log[d] = append(cars, d), []did.OpLine{r.head(d).Line()}
	}
	for i, d := range cars {
		second := r.head(d).Line()
		second.Operation.Prev = &r.head(d).CID
		second.Operation.ControlReveal = &did.ControlReveal{Controller: cars[1-i], ControllerHead: r.head(cars[1-i]).CID, Salt: strings.Repeat("A", 43)}
		optest.Sign(t, pqKey(t, 1), &second.Operation)
		log[d] = append(log[d], second)
	}
	asked := 0
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		d, what, _ := strings.Cut(strings.TrimPrefix(req.URL.Path, "/"), "/")
		if log[d] == nil || asked > 20 {
			return false
		}
		asked++
		if what == "data" {
			cid, err := did.ComputeCID(&log[d][1].Operation)
			assert.NoError(t, err)
			_ = json.NewEncoder(w).Encode(map[string]string{"cid": cid})
		} else {
			_ = json.NewEncoder(w).Encode(log[d])
		}
		return true
	})
	r.refused(r.signOp(cars[0], r.next(cars[0]), "--key-file", r.pqFile(1), "--yes"), "says that a car controls it, which no registry takes")
	assert.LessOrEqual(t, asked, 4)
}

// The signed operation holds texts of somebody else in one long line, so it does not go
// to a terminal.
func TestOpSignGivesATerminalNoOperation(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	op := r.next(d)
	op.AlsoKnownAs = []string{signuitest.Flood}
	r.outTerm = true
	r.refused(r.signOp(d, op, "--kms-key", r.kmsKey(1), "--yes"), "write it to a file with --out")
	assert.Empty(t, r.kms.signed, "nobody is asked for anything")
	assert.Empty(t, r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes", "--out", r.path("signed.json"))...).stdout)
}

// A car's log can hold an operation that its controller signed. It is checked against the
// keys that the controller had then, whatever it has now.
func TestOpSignReplaysAControlReveal(t *testing.T) {
	r := newRig(t)
	controller := r.lockedPerson(pqKey(t, 1))
	car, o := r.car(walletOf(t, 0x21), controller)
	r.sunsetIn(time.Second)
	r.wait(time.Minute)
	r.ok("pq", "control-reveal", car, "--opening-file", r.file("o.json", o), "--key-file", r.pqFile(1), "--rotation-key", pqKey(t, 7).DIDKey(), "--yes")
	newer := r.next(controller)
	newer.RotationKeys = []string{pqKey(t, 2).DIDKey()}
	r.submit(pqKey(t, 1), controller, newer)
	op := r.next(car)
	op.RotationKeys = append(op.RotationKeys, pqKey(t, 8).DIDKey())
	r.ok(r.signOp(car, op, "--key-file", r.pqFile(7), "--yes")...)

	// Not against those of somebody who is not in the controller's log at all.
	forged := r.head(car)
	reveal := *forged.Operation.ControlReveal
	reveal.ControllerHead = r.head(car).CID
	line := forged.Line()
	line.Operation.ControlReveal = &reveal
	optest.Sign(t, pqKey(t, 1), &line.Operation)
	cid, err := did.ComputeCID(&line.Operation)
	require.NoError(t, err)
	log, err := r.st.GetLog(context.Background(), car)
	require.NoError(t, err)
	r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
		switch req.URL.Path {
		case "/" + car + "/log/audit":
			_ = json.NewEncoder(w).Encode([]did.OpLine{log[0].Line(), line})
		case "/" + car + "/data":
			_ = json.NewEncoder(w).Encode(map[string]string{"cid": cid})
		default:
			return false
		}
		return true
	})
	op.Prev = &cid
	assert.ErrorIs(t, r.refused(r.signOp(car, op, "--key-file", r.pqFile(7), "--yes"), "Operation 2 breaks its rules").err, did.ErrStaleControllerHead)
}

// The rules check many of these strings, and the text does not lean on that.
func TestDescribeShowsNothingRaw(t *testing.T) {
	odd := signuitest.Hostile
	person := did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{odd}, VerificationMethods: map[string]string{odd: odd}, AlsoKnownAs: []string{odd},
		Services: map[string]did.Service{odd: {Type: odd, Endpoint: odd}}, PQCommits: []string{odd}}
	car := did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{odd}, ControlCommitment: &odd}
	who := &carController{did: odd, what: "class L (locked)", state: did.StateLocked}
	for _, kind := range []string{did.OpTypeCreate, did.OpTypeTransfer, did.OpTypeMove, did.OpTypeRevokeSince, did.OpTypeTombstone} {
		for _, before := range []*did.Operation{nil, &person, &car} {
			for _, from := range []string{"", odd} {
				for _, controller := range []*carController{nil, who} {
					op := &did.UnsignedOperation{Type: kind, Network: odd, RotationKeys: []string{odd, odd + "2"}, VerificationMethods: map[string]string{odd + "2": odd},
						AlsoKnownAs: []string{odd + "2"}, Services: map[string]did.Service{odd + "2": {Type: odd, Endpoint: odd}}, ControlCommitment: &odd,
						PQCommits: []string{odd + "2"}, ControlReveal: &did.ControlReveal{Controller: odd, ControllerHead: odd, Salt: odd},
						EffectiveAt: &odd, RevokeSince: &odd, Prev: &odd, Alg: odd}
					p := &proposal{view: &registryView{}, whose: "did:dimo:x", op: op, signer: odd, from: from, before: controller, after: controller}
					if before != nil {
						p.head = &store.OperationRecord{CID: odd, Operation: *before}
					}
					text, err := p.describe(time.Now())
					require.NoError(t, err)
					signuitest.Check(t, text)
					shows(t, text, signuitest.Shown)
				}
			}
		}
	}
	err := refusal(&handlers.Rejection{Status: 400, Body: map[string]any{"error": odd}})
	assert.Equal(t, "the registry would refuse this operation: "+signuitest.Shown, err.Error())
}

// An opening can come from somebody else, and its controller is shown to whoever signs.
func TestAnOpeningNamesAWellFormedController(t *testing.T) {
	r := newRig(t)
	locked := r.lockedPerson(pqKey(t, 1))
	for _, controller := range []string{signuitest.Hostile, locked + "\r\x1b[1A", locked + ", class L (locked)", locked[:len(locked)-1], "did:web:example.com"} {
		car, odd := r.car(walletOf(t, 0x21), controller)
		file := r.file("opening.json", odd)
		op := r.next(car)
		op.RotationKeys = []string{pqKey(t, 1).DIDKey(), pqKey(t, 2).DIDKey()}
		sign := r.signOp(car, op, "--key-file", keyFilePath(car), "--yes")
		r.refused(append(slices.Clone(sign), "--opening-file", file), "no did:dimo DID")
		require.NoError(t, SaveOpening(car, odd))
		r.refused(sign, "no did:dimo DID")

		view, err := viewRegistry(context.Background(), client.New(r.url))
		require.NoError(t, err)
		_, err = view.controllerOf(context.Background(), r.head(car).Operation.ControlCommitment, []control.Opening{odd})
		require.ErrorContains(t, err, "no did:dimo DID")
		signuitest.Check(t, err.Error())
		signuitest.Check(t, (&carController{did: controller, what: "class L (locked)"}).String())
	}
	assert.Equal(t, `"`+signuitest.Shown+"\",\nclass L (locked)", (&carController{did: signuitest.Hostile, what: "class L (locked)"}).String())

	// Also one that fits no commitment, of which nothing would be shown.
	car, _ := r.car(walletOf(t, 0x22), locked)
	stray := opening(signuitest.Hostile, 0, 9)
	sign := r.signOp(car, r.next(car), "--key-file", keyFilePath(car), "--yes")
	r.refused(append(slices.Clone(sign), "--opening-file", r.file("stray.json", stray)), "no did:dimo DID", signuitest.Shown)
	require.NoError(t, SaveOpening(car, stray))
	r.refused(sign, "no did:dimo DID", signuitest.Shown)

	// A record that is there and can't be read is not the same as none.
	require.NoError(t, os.WriteFile(openingFilePath(car), []byte("{"), 0o600))
	r.refused(r.signOp(car, r.next(car), "--key-file", keyFilePath(car), "--yes"), openingFilePath(car))
}

// What a directory or KMS answers is quoted in an error, and stays on its line.
func TestErrorsFromOutsideStayOnTheirLine(t *testing.T) {
	r := newRig(t)
	d := r.lockedPerson(pqKey(t, 1))
	op := r.next(d)
	args := r.signOp(d, op, "--key-file", r.pqFile(1), "--yes")
	for _, path := range []string{"/health", "/log/audit", "/data"} {
		for _, status := range []int{http.StatusOK, http.StatusBadRequest, http.StatusServiceUnavailable} {
			r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
				if !strings.HasSuffix(req.URL.Path, path) {
					return false
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte(signuitest.Hostile))
				return true
			})
			res := r.refused(args)
			if status != http.StatusOK {
				assert.Contains(t, res.err.Error(), signuitest.Shown, "%s %d", path, status)
			}
		}
	}
	for name, health := range map[string]map[string]any{
		"network": {"network": signuitest.Hostile, "pqSunset": nil},
		"sunset":  {"network": did.NetworkProd, "pqSunset": signuitest.Hostile},
	} {
		r.onRequest(func(w http.ResponseWriter, req *http.Request) bool {
			if req.URL.Path != "/health" {
				return false
			}
			_ = json.NewEncoder(w).Encode(health)
			return true
		})
		first := person(pqKey(t, 3).DIDKey())
		r.refused([]string{"op", "sign", "--key-file", r.pqFile(3), "--yes", r.file("first-"+name+".json", first)})
	}
	r.onRequest(nil)

	args = r.signOp(d, op, "--kms-key", r.kmsKey(1), "--yes")
	r.kms.keyErr = errors.New(signuitest.Hostile)
	r.refused(args, signuitest.Shown)
	r.kms.keyErr, r.kms.signErr = nil, &types.KMSInternalException{Message: &[]string{signuitest.Hostile}[0]}
	res := r.refused(args, signuitest.Shown)
	var internal *types.KMSInternalException
	assert.ErrorAs(t, res.err, &internal, "it is still that error")
	r.refused(r.signOp(d, op, "--kms-key", signuitest.Hostile, "--yes"), signuitest.Shown)

	r.kms.openErr = errors.New(signuitest.Hostile)
	r.refused(args, signuitest.Shown)

	// The names of files too, and what is in a key file.
	odd := r.path(signuitest.Hostile)
	r.refused([]string{"op", "sign", "--did", d, "--key-file", odd, r.file("op.json", op)}, signuitest.Shown)
	r.refused([]string{"op", "sign", "--did", d, "--key-file", r.pqFile(1), odd}, signuitest.Shown)
	r.refused(r.signOp(d, op, "--key-file", r.pqFile(1), "--opening-file", odd), signuitest.Shown)
	r.refused(r.signOp(d, op, "--key-file", r.pqFile(1), "--offline-head", odd), signuitest.Shown)
	r.refused(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes", "--out", r.path(signuitest.Hostile+"/x")), signuitest.Shown)
	r.refused(r.signOp(d, op, "--key-file", r.file("key.json", KeyEntry{DID: signuitest.Hostile, Curve: signuitest.Hostile, DIDKey: signuitest.Hostile})))
	shows(t, r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes", "--out", odd)...).stderr, signuitest.Shown)
	r.refused(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes", "--out", odd), signuitest.Shown)
}

// oddDir puts the rig's files, and dimocli's own, in a folder with a name that is one long
// attack on the terminal.
func (r *rig) oddDir() {
	r.t.Helper()
	r.dir = filepath.Join(r.t.TempDir(), signuitest.Hostile)
	require.NoError(r.t, os.Mkdir(r.dir, 0o700))
	r.t.Setenv("HOME", r.dir)
}

func TestOpSignQuotesNamesOfFiles(t *testing.T) {
	r := newRig(t)
	r.oddDir()
	d := r.lockedPerson(pqKey(t, 1))
	op, genesis := r.next(d), r.file("head.json", r.head(d).Operation)
	key := r.pqFile(1)
	shown := func(text string) {
		t.Helper()
		shows(t, text, signuitest.Shown)
	}
	offline := func(head string, op *did.Operation, more ...string) []string {
		return append([]string{"op", "sign", "--key-file", key, "--yes", "--offline-head", head, r.file("op.json", op)}, more...)
	}
	shown(r.ok(offline(genesis, op)...).stderr)
	r.refused(offline(genesis, op, "--did", "did:dimo:"+strings.Repeat("a", 24)), signuitest.Shown)
	r.refused(offline(r.file("dead.json", did.Operation{Type: did.OpTypeTombstone, Prev: op.Prev}), op), signuitest.Shown)

	r.submit(pqKey(t, 1), d, op)
	second, third := r.file("second.json", r.head(d).Operation), r.next(d)
	third.AlsoKnownAs = []string{"at://a"}
	shown(r.ok(offline(second, third)...).stderr)
	shown(r.ok(offline(second, third, "--did", d)...).stderr)
	r.refused(offline(second, third, "--did", signuitest.Hostile), "is no did:dimo DID", signuitest.Shown)

	sign := func(path string, more ...string) []string {
		return append([]string{"op", "sign", "--did", d, "--key-file", key, "--yes", path}, more...)
	}
	good := r.file("good.json", third)
	r.refused(sign(r.file("large.json", strings.Repeat(" ", maxOpFile+1))), signuitest.Shown)
	r.refused(sign(r.file("list.json", "[]")), signuitest.Shown)
	r.refused(sign(r.dir), signuitest.Shown)
	r.refused(sign(good, "--out", good+"/x"), signuitest.Shown)
	r.refused(sign(good, "--opening-file", r.file("none.json", "{}")), signuitest.Shown)
	r.refused(sign(good, "--opening-file", r.file("other.json", opening(d, 0, 1))), "fits neither", signuitest.Shown)
	require.NoError(t, os.MkdirAll(keystoreDir(), 0o700))
	require.NoError(t, os.WriteFile(openingFilePath(d), []byte("{"), 0o600))
	r.refused(sign(good), "dimocli's own record", signuitest.Shown)
}

// An operation with a field that describe does not know would be signed on the word of a
// partial text. Whoever adds one shows it there, and then adds it here.
func TestDescribeKnowsEveryField(t *testing.T) {
	fields := func(v any) (names []string) {
		for i := range reflect.TypeOf(v).NumField() {
			names = append(names, reflect.TypeOf(v).Field(i).Name)
		}
		return names
	}
	assert.Equal(t, []string{"Type", "Network", "RotationKeys", "VerificationMethods", "AlsoKnownAs", "Services", "ControlCommitment",
		"PQCommits", "PQReveal", "ControlReveal", "EffectiveAt", "RevokeSince", "Prev", "Alg"}, fields(did.UnsignedOperation{}))
	assert.Equal(t, []string{"Type", "Endpoint"}, fields(did.Service{}))
	assert.Equal(t, []string{"Key", "Salt"}, fields(did.PQReveal{}))
	assert.Equal(t, []string{"Controller", "ControllerHead", "Era", "Salt"}, fields(did.ControlReveal{}))

	p := &proposal{view: &registryView{}, op: &did.UnsignedOperation{Type: "dimo_lend"}}
	text, err := p.describe(time.Now())
	assert.ErrorContains(t, err, `does not know what an operation of the type "dimo_lend" does`)
	assert.Empty(t, text)
}
