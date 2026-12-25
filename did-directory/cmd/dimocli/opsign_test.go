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

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui/signuitest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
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
  follows    QmUX5ZUvgiRWZTjRVXr78rWaL78aupcGg8G9viPrMXMGJW, the DID's latest one
  signs now  8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...4EaA9fk5svmJ)
  class      C (classical) -> L (locked)
  sunset     none is set

Rotation keys, which can change the DID
  removes  8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...4EaA9fk5svmJ)
  adds     a7b0-e01a-1010-0cf9-b790  (ML-DSA-65, did:key:z5FbkD4B...yM1RrShtHiop)
  adds     f8e9-eaa5-09c8-5e46-495a  (ML-DSA-65, did:key:z5FbTvv1...DUqeSiBxRUyU)

Verification methods, which sign in and sign data as the DID
  keeps    #signing  8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...4EaA9fk5svmJ)

None, before it or after: commitments, services, other names

WARNING: this locks the DID. From now on only the ML-DSA rotation keys above can change it. No classical key
can undo that, not even the one it had until now.

WARNING: this takes a rotation key away from you. The key that signs now can change nothing on this DID after it.

NOTE: none of the verification methods is a rotation key any more. dauth gives the scope approve only to a
sign-in with a rotation key, so it will refuse that to this DID.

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
  follows    `+r.head(d).CID+`, the DID's latest one
  signs now  8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...4EaA9fk5svmJ)
  class      K (committed), as before
  sunset     none is set

Rotation keys, which can change the DID
  keeps    8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...4EaA9fk5svmJ)

Commitments to post-quantum keys, which can take the DID over after the sunset
  removes  `+mine+`
  adds     `+theirs+`

Verification methods, which sign in and sign data as the DID
  keeps    #signing  8c0b-85c5-7d8e-fc7b-ca0a  (ES256, did:key:zDnaeQa8...4EaA9fk5svmJ)

None, before it or after: services, other names

WARNING: this drops commitments of the DID, 1 in all. The keys and recovery codes behind them can't take the DID
over any more, and their openings are worth nothing.

NOTE: a commitment hides its key, and whoever has that key can take the DID after the sunset. Each one that is
added must be yours: your openings file lists them.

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
  type       dimo_transfer: hands the car to a new controller, and starts era 1
  follows    QmZoM1x8K9jfWoyEVCuUwBJtJ2M9fNeT92MET8Gd5vuq2L, the DID's latest one
  effective  2027-03-01T12:00:00Z
  signs now  0788-1f78-c97a-c93d-64f8  (ML-DSA-65, did:key:z5FbhwzP...LSqG12djhDte)
  class      L (locked), as before
  sunset     none is set

Rotation keys, which can change the DID
  removes  0788-1f78-c97a-c93d-64f8  (ML-DSA-65, did:key:z5FbhwzP...LSqG12djhDte)
  adds     `+signui.DescribeKey(pqKey(t, 7).DIDKey())+`

Control commitment, which hides who controls the car
  removes  sha256:ikBc1236XHgcEg5lNUPfYGgpmygL-Go10hv1-_JG67o
  adds     sha256:KvdbY0SZOOmPPbMTrMgTJJJ3dxOlPoAwtae57JnlNv8

Services
  adds     #dimo_prior_era  "DimoPriorEraMode"  "erasable"

None, before it or after: commitments, verification methods, other names

WARNING: one rotation key is left. If it is lost, only the car's controller can change the car, and only after
the sunset.

WARNING: this takes a rotation key away from you. The key that signs now can change nothing on this DID after it.

WARNING: this changes who controls the car, from 2027-03-01T12:00:00Z on.
The commitment hides who the controller is then: sign only if you have it from somebody you trust.

WARNING: it lets the new controller erase the car's history from before the transfer.

NOTE: the registry takes this operation only until 2027-03-01T12:05:00Z, 5m0s after its effective time.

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
	assert.Contains(t, res.stderr, "adds     "+signui.DescribeKey(pqKey(t, 2).DIDKey()))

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
	assert.Contains(t, res.stderr, `names the algorithm "ES256"`)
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
	assert.Contains(t, res.stderr, `adds     "at://a"`, "what there is to confirm is shown")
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
	r.refused([]string{"op", "sign", "--key-file", r.pqFile(3), "--did", d, r.file("op.json", good), "--yes"}, "can't sign this operation. It takes one of these:\n  "+signui.DescribeKey(pqKey(t, 1).DIDKey()), signui.Fingerprint(pqKey(t, 3).DIDKey()))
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
	assert.Contains(t, res.stderr, "Reveals the key that signs now, and the salt that opens the commitment to it\n  "+commit)
	assert.Contains(t, res.stderr, "which has passed")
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
		assert.Contains(t, res.stderr, want)
	}
	assert.NotContains(t, res.stderr, "and whose DID it is")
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
	assert.Contains(t, res.stderr, "DID        not known")
	assert.Contains(t, res.stderr, "and whose DID it is")
	assert.Contains(t, r.ok(offline(next, second, "--did", d)...).stderr, d+", as you say")

	// Nor in what era a car is. The rules still run on what there is.
	car, _ := r.car(pqKey(t, 1), d)
	r.submit(pqKey(t, 1), car, r.next(car))
	at := r.now().Format(time.RFC3339)
	sale := &did.Operation{Type: did.OpTypeTransfer, RotationKeys: []string{pqKey(t, 4).DIDKey()}, AlsoKnownAs: []string{}, Services: map[string]did.Service{},
		ControlCommitment: commitTo(t, opening(d, 1, 2)), EffectiveAt: &at, Prev: &r.head(car).CID}
	carHead := r.file("car.json", r.head(car).Operation)
	res = r.ok(offline(sale, carHead)...)
	assert.Contains(t, res.stderr, "starts a new era")
	res = r.ok(offline(sale, carHead, "--opening-file", r.file("sale.json", opening(d, 1, 2)))...)
	assert.Contains(t, res.stderr, `"`+d+`", which was not looked up`)
	sale.RotationKeys = []string{pqKey(t, 1).DIDKey()}
	assert.ErrorIs(t, r.refused(offline(sale, carHead)).err, did.ErrTransferKeepsKeys)

	// Whether the controller is locked is a question for the registry, so nobody has
	// answered it.
	open, known := r.car(walletOf(t, 0x11), d)
	lock := r.next(open)
	lock.RotationKeys = []string{pqKey(t, 1).DIDKey(), pqKey(t, 1).DIDKey()}
	res = r.ok("op", "sign", "--offline-head", r.file("open.json", r.head(open).Operation), "--key-file", keyFilePath(open),
		"--opening-file", r.file("known.json", known), "--yes", r.file("lock.json", lock))
	assert.Contains(t, res.stderr, "nobody has checked that the car's controller is locked: "+signui.Quote(d))
	assert.NotContains(t, res.stderr, "the car's controller is not locked")
	assert.Contains(t, res.stderr, "one rotation key is left", "the same key twice is one key")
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
	assert.Contains(t, res.stderr, "DID        "+d)
	assert.Contains(t, res.stderr, "makes the DID")
	assert.NotContains(t, res.stderr, "this locks the DID", "there was nothing to lock")
	assert.Contains(t, res.stderr, "one rotation key is left")
	_, err = client.New(r.url).Submit(context.Background(), d, signed)
	require.NoError(t, err)

	r.refused([]string{"op", "sign", "--kms-key", r.kmsKey(1), "--yes", path}, "which exists")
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
		}, want: []string{"nobody has checked that\nit can", "--opening-file"}},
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
			d, op := c.op(w)
			args := w.signOp(d, op, "--key-file", w.pqFile(signer), "--yes")
			if c.args != nil {
				args = append(args, c.args(w)...)
			}
			shown := w.ok(args...).stderr
			for _, want := range c.want {
				assert.Contains(t, shown, want)
			}
			for _, absent := range c.absent {
				assert.NotContains(t, shown, absent)
			}
		})
	}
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
	assert.Contains(t, res.stderr, `"at://\u0430"`)
	assert.Contains(t, res.stderr, `"\U0001f697"`)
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
		for _, want := range []string{`removes  #"` + signuitest.Shown + `"`, `removes  #"` + signuitest.Shown + `"  "` + signuitest.Shown + `"  "` + signuitest.Shown + `"`,
			`removes  "` + signuitest.Shown + `"`} {
			assert.Contains(t, shown, want)
		}
		if genesis.ControlCommitment == nil {
			assert.Contains(t, shown, `no valid key, "a\x1b[2J`, "a key")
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
					assert.Contains(t, text, signuitest.Shown)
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
	assert.Equal(t, `"`+signuitest.Shown+`", class L (locked)`, (&carController{did: signuitest.Hostile, what: "class L (locked)"}).String())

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
	assert.Contains(t, r.ok(r.signOp(d, op, "--key-file", r.pqFile(1), "--yes", "--out", odd)...).stderr, signuitest.Shown)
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
	shows := func(text string) {
		t.Helper()
		assert.Contains(t, text, signuitest.Shown)
	}
	offline := func(head string, op *did.Operation, more ...string) []string {
		return append([]string{"op", "sign", "--key-file", key, "--yes", "--offline-head", head, r.file("op.json", op)}, more...)
	}
	alg := *op
	alg.Alg, alg.Sig = didkey.AlgES256, "x"
	shows(r.ok("op", "sign", "--did", d, "--key-file", key, "--yes", r.file("alg.json", &alg)).stderr)
	shows(r.ok(offline(genesis, op)...).stderr)
	r.refused(offline(genesis, op, "--did", "did:dimo:"+strings.Repeat("a", 24)), signuitest.Shown)
	r.refused(offline(r.file("dead.json", did.Operation{Type: did.OpTypeTombstone, Prev: op.Prev}), op), signuitest.Shown)

	r.submit(pqKey(t, 1), d, op)
	second, third := r.file("second.json", r.head(d).Operation), r.next(d)
	third.AlsoKnownAs = []string{"at://a"}
	shows(r.ok(offline(second, third)...).stderr)
	shows(r.ok(offline(second, third, "--did", d)...).stderr)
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
