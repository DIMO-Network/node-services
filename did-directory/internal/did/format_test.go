package did

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/internal/strictjson"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/multiformats/go-multibase"
	"github.com/multiformats/go-multihash"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sign signs op with s as an operation is signed: alg names s's key and is
// inside the signed bytes. It is this package's one way to a real signature.
func sign(t *testing.T, s didkey.Signer, op *Operation) *Operation {
	t.Helper()
	op.Alg = s.Algorithm()
	m, err := op.SigningBytes()
	require.NoError(t, err)
	op.Sig, err = s.SignDomain(context.Background(), didkey.DomainOp, m)
	require.NoError(t, err)
	return op
}

// wellSigned gives op an alg and a signature that has the right form and
// verifies under no key, for the tests that stop at an operation's shape.
func wellSigned(op *Operation) *Operation {
	op.Alg, op.Sig = didkey.AlgES256, strings.Repeat("A", 86)
	return op
}

// pqSigner is a signer for the ML-DSA key of a seed that starts at first and
// counts up.
func pqSigner(t *testing.T, params mldsa.Parameters, first byte) didkey.Signer {
	t.Helper()
	priv, err := mldsa.NewPrivateKey(params, seq(first))
	require.NoError(t, err)
	s, err := didkey.NewMLDSASigner(priv)
	require.NoError(t, err)
	return s
}

// seq is the 32 bytes that start at first and count up.
func seq(first byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = first + byte(i)
	}
	return b
}

// mldsa44Key is a well-formed did:key of the parameter set did:dimo refuses.
func mldsa44Key(t *testing.T) string {
	t.Helper()
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seq(0))
	require.NoError(t, err)
	enc, err := multibase.Encode(multibase.Base58BTC, append(binary.AppendUvarint(nil, 0x1210), priv.PublicKey().Bytes()...))
	require.NoError(t, err)
	return "did:key:" + enc
}

func testSalt(first byte) string { return base64.RawURLEncoding.EncodeToString(seq(first)) }

// testCommit is the commitment to the ML-DSA-65 key of seed first, under the
// salt of the same bytes.
func testCommit(t *testing.T, first byte) string {
	t.Helper()
	c, err := pqcommit.Commit(pqSigner(t, mldsa.MLDSA65(), first).DIDKey(), testSalt(first))
	require.NoError(t, err)
	return c
}

func testCommits(t *testing.T, firsts ...byte) []string {
	t.Helper()
	out := make([]string, len(firsts))
	for i, f := range firsts {
		out[i] = testCommit(t, f)
	}
	slices.Sort(out)
	return out
}

// uncontrolled is a well-formed genesis of a person, and its update.
func uncontrolled(t *testing.T) (genesis, update *Operation) {
	t.Helper()
	key, k := generateTestKey(t)
	base := func() *Operation {
		return &Operation{Type: OpTypeCreate, RotationKeys: []string{k}, VerificationMethods: map[string]string{"signing": k},
			AlsoKnownAs: []string{}, Services: map[string]Service{}}
	}
	genesis, update = base(), base()
	update.Prev = ptr("cid")
	return sign(t, key, genesis), sign(t, key, update)
}

// with is a copy of op with edit applied. The signature no longer covers it,
// which no shape rule looks at.
func with(op *Operation, edit func(*Operation)) *Operation {
	out := *op
	edit(&out)
	return &out
}

// everyField has a value in every field of an operation, so a field that a
// copy or an encoding drops shows.
func everyField() *Operation {
	return &Operation{
		Type: "t", Network: "n", RotationKeys: []string{"rk"}, VerificationMethods: map[string]string{"b": "2", "a": "1"},
		AlsoKnownAs: []string{"aka"}, Services: map[string]Service{"s": {Type: "st", Endpoint: "https://e.example/?a=1&b=<2>"}},
		ControlCommitment: ptr("cc"), PQCommits: []string{"pc"}, PQReveal: &PQReveal{Key: "rk1", Salt: "rs"},
		ControlReveal: &ControlReveal{Controller: "ctl", ControllerHead: "head", Era: 7, Salt: "cs"},
		EffectiveAt:   ptr("ea"), RevokeSince: ptr("rs"), Prev: ptr("p"), Alg: "alg", Sig: "sig",
	}
}

// The signed bytes are this exact text: the fields in the spec's order, map
// keys sorted, HTML-safe escapes, no signature.
func TestSigningBytesFieldOrder(t *testing.T) {
	op := everyField()
	v := reflect.ValueOf(*op)
	for i := range v.NumField() {
		require.False(t, v.Field(i).IsZero(), "%s has no value", v.Type().Field(i).Name)
	}
	const unsigned = `{"type":"t","network":"n","rotationKeys":["rk"],"verificationMethods":{"a":"1","b":"2"},` +
		`"alsoKnownAs":["aka"],"services":{"s":{"type":"st","endpoint":"https://e.example/?a=1\u0026b=\u003c2\u003e"}},` +
		`"controlCommitment":"cc","pqCommits":["pc"],"pqReveal":{"key":"rk1","salt":"rs"},` +
		`"controlReveal":{"controller":"ctl","controllerHead":"head","era":7,"salt":"cs"},` +
		`"effectiveAt":"ea","revokeSince":"rs","prev":"p","alg":"alg"`
	m, err := op.SigningBytes()
	require.NoError(t, err)
	assert.Equal(t, unsigned+`}`, string(m))

	stored, err := json.Marshal(op)
	require.NoError(t, err)
	assert.Equal(t, unsigned+`,"sig":"sig"}`, string(stored), "the stored form is the signed one plus sig")
	assert.Equal(t, op, op.ToUnsigned().Signed("alg", "sig"), "nothing is lost on the way to the signed bytes and back")

	// What is absent is left out, except alg and the fields that were always
	// written.
	m, err = (&Operation{}).SigningBytes()
	require.NoError(t, err)
	assert.Equal(t, `{"type":"","rotationKeys":null,"verificationMethods":null,"alsoKnownAs":null,"services":null,"prev":null,"alg":""}`, string(m))
}

func TestSignedSetsAlgAndSig(t *testing.T) {
	u := everyField().ToUnsigned()
	op := u.Signed("ES256K", "s2")
	assert.Equal(t, "ES256K", op.Alg)
	assert.Equal(t, "s2", op.Sig)
	assert.Equal(t, "alg", u.Alg, "the input is not changed")
}

// The same operation under another alg is another operation: nobody can move a
// signature from one algorithm to another and keep the DID or the CID.
func TestAlgIsInsideTheDIDAndCID(t *testing.T) {
	genesis, _ := uncontrolled(t)
	other := with(genesis, func(o *Operation) { o.Alg = didkey.AlgES256K })
	d1, err := DeriveFromGenesis(genesis)
	require.NoError(t, err)
	d2, err := DeriveFromGenesis(other)
	require.NoError(t, err)
	assert.NotEqual(t, d1, d2)
	c1, err := ComputeCID(genesis)
	require.NoError(t, err)
	c2, err := ComputeCID(other)
	require.NoError(t, err)
	assert.NotEqual(t, c1, c2)

	// The network is inside the DID too, so the same keys have another DID on
	// another network.
	d3, err := DeriveFromGenesis(with(genesis, func(o *Operation) { o.Network = "const1" }))
	require.NoError(t, err)
	assert.NotEqual(t, d1, d3)
}

func TestNetworkRules(t *testing.T) {
	genesis, update := uncontrolled(t)
	on := func(op *Operation, network string) *Operation {
		return with(op, func(o *Operation) { o.Network = network })
	}

	assert.NoError(t, ValidateCreate(genesis, NetworkProd))
	assert.NoError(t, ValidateCreate(on(genesis, "const1"), "const1"))
	assert.NoError(t, ValidateUpdate(update))

	for name, err := range map[string]error{
		"a const1 genesis on prod":            ValidateCreate(on(genesis, "const1"), NetworkProd),
		"a prod genesis that names prod":      ValidateCreate(on(genesis, "prod"), NetworkProd),
		"a prod genesis on const1":            ValidateCreate(genesis, "const1"),
		"another network's genesis on const1": ValidateCreate(on(genesis, "const2"), "const1"),
		"a registry with no network":          ValidateCreate(genesis, ""),
		"an update that names one":            ValidateUpdate(on(update, "const1")),
		"an update that names prod":           ValidateUpdate(on(update, "prod")),
		"a tombstone that names one":          ValidateUpdate(on(updateOfType(t, OpTypeTombstone), "const1")),
		"a network longer than any":           ValidateCreate(on(genesis, strings.Repeat("a", 33)), "const1"),
	} {
		assert.ErrorIs(t, err, ErrNetwork, name)
	}

	// A genesis sent again reaches ValidateUpdate, because its DID exists. The
	// error must hold for it too: it is a genesis.
	assert.EqualError(t, ValidateUpdate(on(genesis, "const1")), ErrNetwork.Error()+": an operation on an existing DID carries no network")
}

func TestValidateNetwork(t *testing.T) {
	for _, ok := range []string{NetworkProd, "const1", "a", "0", "local-dev", strings.Repeat("a", 32)} {
		assert.NoError(t, ValidateNetwork(ok), ok)
	}
	for _, bad := range []string{"", "Prod", "PROD", "const_1", "const 1", "const1\n", "é", strings.Repeat("a", 33)} {
		assert.Error(t, ValidateNetwork(bad), "%q", bad)
	}
}

// alg and sig are checked before anything else the operation says, and before
// any key is decoded: every operation here has keys that do not decode.
func TestSigChecksBeforeVerification(t *testing.T) {
	junk := func(alg, sig string) *Operation {
		return &Operation{Type: "bogus", Network: "nope", RotationKeys: []string{"junk"},
			VerificationMethods: map[string]string{"signing": "junk"}, Alg: alg, Sig: sig}
	}
	zeros := func(n int) string { return base64.RawURLEncoding.EncodeToString(make([]byte, n)) }
	// r = 1 and the lowest s that is not low.
	highS := func(n *big.Int) string {
		rs := make([]byte, 64)
		rs[31] = 1
		new(big.Int).Add(new(big.Int).Rsh(n, 1), big.NewInt(1)).FillBytes(rs[32:])
		return base64.RawURLEncoding.EncodeToString(rs)
	}

	for name, c := range map[string]struct {
		alg, sig string
		want     error
	}{
		"alg missing":            {"", zeros(64), ErrUnknownAlg},
		"ML-DSA-44":              {"ML-DSA-44", zeros(2420), ErrUnknownAlg},
		"alg in lower case":      {"es256", zeros(64), ErrUnknownAlg},
		"sig missing":            {didkey.AlgES256, "", ErrBadSignature},
		"sig too short":          {didkey.AlgES256, zeros(63), ErrBadSignature},
		"an ML-DSA-65 sig as 87": {didkey.AlgMLDSA87, zeros(3309), ErrBadSignature},
		"padding":                {didkey.AlgES256, zeros(64) + "==", ErrNonCanonical},
		"trailing bits":          {didkey.AlgES256, strings.Repeat("A", 85) + "B", ErrNonCanonical},
		"a line break":           {didkey.AlgES256, zeros(64) + "\r\n", ErrNonCanonical},
		"high s, P-256":          {didkey.AlgES256, highS(elliptic.P256().Params().N), ErrNonCanonical},
		"high s, secp256k1":      {didkey.AlgES256K, highS(secp256k1.Params().N), ErrNonCanonical},
	} {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, ValidateCreate(junk(c.alg, c.sig), NetworkProd), c.want)
			assert.ErrorIs(t, ValidateUpdate(junk(c.alg, c.sig)), c.want)
		})
	}

	// The next check is the network's, so these three got past alg and sig.
	for alg, n := range map[string]int{didkey.AlgES256: 64, didkey.AlgMLDSA65: 3309, didkey.AlgMLDSA87: 4627} {
		assert.ErrorIs(t, ValidateCreate(junk(alg, zeros(n)), NetworkProd), ErrNetwork, alg)
		assert.ErrorIs(t, ValidateUpdate(junk(alg, zeros(n))), ErrNetwork, alg)
	}
}

// The registry answers with these errors, so an alg from the caller must not
// come back at any length.
func TestLongAlgIsNotQuoted(t *testing.T) {
	genesis, _ := uncontrolled(t)
	err := ValidateCreate(with(genesis, func(o *Operation) { o.Alg = strings.Repeat("x", 50_000) }), NetworkProd)
	require.ErrorIs(t, err, ErrUnknownAlg)
	assert.Less(t, len(err.Error()), 100)
}

// base58 decoding is quadratic, so every length is checked before anything is
// decoded. The keys here are junk that a decoder would report as such.
func TestLimitsRunBeforeDecoding(t *testing.T) {
	genesis, update := uncontrolled(t)
	junk := "did:key:z" + strings.Repeat("2", 3000-len("did:key:z"))
	long := "did:key:z" + strings.Repeat("2", MaxDIDKeyBytes)
	fiveJunk := map[string]string{}
	for i := range MaxPQVerificationMethods + 1 {
		fiveJunk[fmt.Sprintf("pq%d", i)] = junk
	}

	for name, c := range map[string]struct {
		edit func(*Operation)
		want error
	}{
		"five 3,000-byte verification methods": {func(o *Operation) {
			o.RotationKeys, o.VerificationMethods = []string{junk}, fiveJunk
		}, ErrTooManyPQKeys},
		"four commitments": {func(o *Operation) {
			o.RotationKeys, o.PQCommits = []string{junk}, slices.Repeat([]string{strings.Repeat("0", pqcommit.Len)}, pqcommit.Max+1)
		}, ErrBadPQCommit},
		"a long commitment": {func(o *Operation) {
			o.RotationKeys, o.PQCommits = []string{junk}, []string{"z" + strings.Repeat("2", 47)}
		}, ErrBadPQCommit},
		"a short controlCommitment": {func(o *Operation) {
			o.RotationKeys, o.ControlCommitment = []string{junk}, ptr("sha256:AA")
		}, ErrNonCanonical},
		"a long revealed key": {func(o *Operation) {
			o.RotationKeys, o.PQReveal = []string{junk}, &PQReveal{Key: long, Salt: testSalt(0)}
		}, ErrBadPQReveal},
		"a long pqReveal salt": {func(o *Operation) {
			o.RotationKeys, o.PQReveal = []string{junk}, &PQReveal{Key: junk, Salt: testSalt(0) + "A"}
		}, ErrBadPQReveal},
		"a long controller": {func(o *Operation) {
			o.RotationKeys = []string{junk}
			o.ControlReveal = &ControlReveal{Controller: DIDPrefix + strings.Repeat("a", 56), ControllerHead: "junk", Salt: testSalt(0)}
		}, ErrBadPQReveal},
		"a long controllerHead": {func(o *Operation) {
			o.RotationKeys = []string{junk}
			o.ControlReveal = &ControlReveal{Controller: "junk", ControllerHead: strings.Repeat("2", 65), Salt: testSalt(0)}
		}, ErrBadPQReveal},
		"a short controlReveal salt": {func(o *Operation) {
			o.RotationKeys = []string{junk}
			o.ControlReveal = &ControlReveal{Controller: "junk", ControllerHead: "junk", Salt: "AA"}
		}, ErrBadPQReveal},
		"a long network": {func(o *Operation) {
			o.RotationKeys, o.Network = []string{junk}, strings.Repeat("a", 33)
		}, ErrNetwork},
		"over 64 KiB": {func(o *Operation) {
			o.RotationKeys, o.AlsoKnownAs = []string{junk}, []string{strings.Repeat("a", MaxOperationBytes)}
		}, ErrOperationTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			// A signature that would fail too: the limits come before it.
			edit := func(o *Operation) { c.edit(o); o.Sig = "" }
			for _, err := range []error{ValidateCreate(with(genesis, edit), NetworkProd), ValidateUpdate(with(update, edit))} {
				assert.ErrorIs(t, err, c.want)
				assert.NotErrorIs(t, err, ErrInvalidKey)
				assert.NotErrorIs(t, err, ErrBadSignature)
			}
		})
	}
}

func TestTombstoneCarriesNoState(t *testing.T) {
	tomb := func(edit func(*Operation)) *Operation { return with(updateOfType(t, OpTypeTombstone), edit) }
	_, k := generateTestKey(t)
	marker := deleteMarker(control.DeleteModeHard)
	lone := func(id, typ, endpoint string) func(*Operation) {
		return func(o *Operation) { o.Services = map[string]Service{id: {Type: typ, Endpoint: endpoint}} }
	}

	for name, edit := range map[string]func(*Operation){
		"empty": func(*Operation) {},
		"null": func(o *Operation) {
			o.RotationKeys, o.VerificationMethods, o.AlsoKnownAs, o.Services = nil, nil, nil, nil
		},
		"effectiveAt":        func(o *Operation) { o.EffectiveAt = ptr("2026-12-24T00:00:00Z") },
		"the soft marker":    lone("dimo_delete", "DimoDeleteMode", "soft"),
		"the hard marker":    lone("dimo_delete", "DimoDeleteMode", "hard"),
		"an empty pqCommits": func(o *Operation) { o.PQCommits = []string{} },
	} {
		assert.NoError(t, ValidateUpdate(tomb(edit)), name)
	}
	for name, edit := range map[string]func(*Operation){
		"a rotation key":        func(o *Operation) { o.RotationKeys = []string{k} },
		"a verification method": func(o *Operation) { o.VerificationMethods = map[string]string{"signing": k} },
		"an alias":              func(o *Operation) { o.AlsoKnownAs = []string{"at://x"} },
		"a controlCommitment":   func(o *Operation) { o.ControlCommitment = ptr(testCommitment(t, "did:dimo:avis", 0)) },
		"pqCommits":             func(o *Operation) { o.PQCommits = testCommits(t, 0) },
		"another service":       lone("x", "Other", "y"),
		"the marker beside another": func(o *Operation) {
			o.Services = map[string]Service{"x": {Type: "Other", Endpoint: "y"}, control.DeleteServiceID: marker[control.DeleteServiceID]}
		},
		"the marker's type under another id": lone("delete", "DimoDeleteMode", "hard"),
		"the marker's id, another type":      lone("dimo_delete", "Other", "hard"),
		"the marker's type in lower case":    lone("dimo_delete", "dimodeletemode", "hard"),
		"endpoint HARD":                      lone("dimo_delete", "DimoDeleteMode", "HARD"),
		"endpoint Soft":                      lone("dimo_delete", "DimoDeleteMode", "Soft"),
		"endpoint with a space":              lone("dimo_delete", "DimoDeleteMode", "hard "),
		"no endpoint":                        lone("dimo_delete", "DimoDeleteMode", ""),
	} {
		assert.ErrorIs(t, ValidateUpdate(tomb(edit)), ErrTombstoneState, name)
	}
}

func TestIDGrammar(t *testing.T) {
	genesis, update := uncontrolled(t)
	k := genesis.RotationKeys[0]
	good := []string{"signing", "a", "Z", "0", "dimo_org", "device-2", "a.b", ".", strings.Repeat("a", 64)}
	bad := []string{"", " ", "device 2", "é", "#signing", "a/b", "a\n", "ſ", strings.Repeat("a", 65)}

	vm := func(id string) func(*Operation) {
		return func(o *Operation) { o.VerificationMethods = map[string]string{"signing": k, id: k} }
	}
	service := func(id string) func(*Operation) {
		return func(o *Operation) { o.Services = map[string]Service{"ok": {}, id: {Type: "t", Endpoint: "e"}} }
	}
	for kind, edit := range map[string]func(string) func(*Operation){"verification method": vm, "service": service} {
		for _, id := range good {
			assert.NoError(t, ValidateCreate(with(genesis, edit(id)), NetworkProd), "%s %q", kind, id)
			assert.NoError(t, ValidateUpdate(with(update, edit(id))), "%s %q", kind, id)
		}
		for _, id := range bad {
			assert.ErrorIs(t, ValidateCreate(with(genesis, edit(id)), NetworkProd), ErrBadID, "%s %q", kind, id)
			assert.ErrorIs(t, ValidateUpdate(with(update, edit(id))), ErrBadID, "%s %q", kind, id)
		}
	}

	// On every type that carries state.
	for _, typ := range []string{OpTypeTransfer, OpTypeRevokeSince, OpTypeMove} {
		op := with(updateOfType(t, typ), func(o *Operation) { o.RotationKeys = []string{k} })
		require.NoError(t, ValidateUpdate(op), typ)
		assert.ErrorIs(t, ValidateUpdate(with(op, func(o *Operation) { o.Services = map[string]Service{"a b": {}} })), ErrBadID, typ)
	}

	// The caller's id comes back shortened.
	err := ValidateCreate(with(genesis, service(strings.Repeat("a", 40_000))), NetworkProd)
	require.ErrorIs(t, err, ErrBadID)
	assert.Less(t, len(err.Error()), 200)
}

func TestPQCommitsFormat(t *testing.T) {
	genesis, update := uncontrolled(t)
	three := testCommits(t, 0x00, 0x20, 0x40)
	commits := func(c ...string) func(*Operation) { return func(o *Operation) { o.PQCommits = c } }

	for name, edit := range map[string]func(*Operation){
		"none": commits(), "one": commits(three[0]), "three": commits(three...),
	} {
		assert.NoError(t, ValidateCreate(with(genesis, edit), NetworkProd), name)
		assert.NoError(t, ValidateUpdate(with(update, edit)), name)
	}
	for name, edit := range map[string]func(*Operation){
		"four":       commits(testCommits(t, 0x00, 0x20, 0x40, 0x60)...),
		"unsorted":   commits(three[1], three[0]),
		"duplicated": commits(three[0], three[0]),
		"prefix u":   commits("u" + three[0][1:]),
		"junk":       commits("z" + strings.Repeat("2", 46)),
	} {
		assert.ErrorIs(t, ValidateCreate(with(genesis, edit), NetworkProd), ErrBadPQCommit, name)
		assert.ErrorIs(t, ValidateUpdate(with(update, edit)), ErrBadPQCommit, name)
	}

	// A car's authority after the sunset is its controller's: it commits to
	// no key of its own.
	car := controlledGenesis(t)
	require.NoError(t, ValidateCreate(car, NetworkProd))
	assert.ErrorIs(t, ValidateCreate(with(car, commits(three[0])), NetworkProd), ErrPQCommitOnControlled)
	for _, typ := range []string{OpTypeTransfer, OpTypeRevokeSince, OpTypeMove} {
		op := with(updateOfType(t, typ), func(o *Operation) { o.RotationKeys = car.RotationKeys })
		require.NoError(t, ValidateUpdate(op), typ)
		assert.ErrorIs(t, ValidateUpdate(with(op, commits(three[0]))), ErrPQCommitOnControlled, typ)
	}
}

func TestRevealShapes(t *testing.T) {
	genesis, update := uncontrolled(t)
	cid, err := ComputeCID(genesis)
	require.NoError(t, err)
	pq := pqSigner(t, mldsa.MLDSA65(), 0).DIDKey()
	pq87 := pqSigner(t, mldsa.MLDSA87(), 0).DIDKey()
	salt := testSalt(0x80)
	const owner = "did:dimo:abcdefghijklmnopqrstuvwx"
	sha1, err := multihash.Encode(seq(0)[:20], multihash.SHA1)
	require.NoError(t, err)
	sha3, err := multihash.Encode(seq(0), multihash.SHA3_256)
	require.NoError(t, err)
	pqReveal := func(key, salt string) *Operation {
		return &Operation{PQReveal: &PQReveal{Key: key, Salt: salt}}
	}
	controlReveal := func(controller, head, salt string) *Operation {
		return &Operation{ControlReveal: &ControlReveal{Controller: controller, ControllerHead: head, Era: 3, Salt: salt}}
	}

	good := map[string]*Operation{
		"no reveal":           {},
		"pqReveal, ML-DSA-65": pqReveal(pq, salt),
		"pqReveal, ML-DSA-87": pqReveal(pq87, salt),
		"controlReveal":       controlReveal(owner, cid, salt),
	}
	for name, r := range good {
		assert.NoError(t, validateReveals(r), name)
	}
	bad := map[string]*Operation{
		"both": {PQReveal: &PQReveal{Key: pq, Salt: salt},
			ControlReveal: &ControlReveal{Controller: owner, ControllerHead: cid, Salt: salt}},
		"a classical key":                    pqReveal(genesis.RotationKeys[0], salt),
		"an ML-DSA-44 key":                   pqReveal(mldsa44Key(t), salt),
		"no key":                             pqReveal("", salt),
		"a pqReveal salt of 31 bytes":        pqReveal(pq, base64.RawURLEncoding.EncodeToString(seq(0)[:31])),
		"a pqReveal salt, spare bits":        pqReveal(pq, salt[:42]+"9"),
		"no pqReveal salt":                   pqReveal(pq, ""),
		"a controller of another kind":       controlReveal("did:plc:abc", cid, salt),
		"no controller":                      controlReveal("", cid, salt),
		"a controller of 23 characters":      controlReveal(owner[:len(owner)-1], cid, salt),
		"a controller of 25 characters":      controlReveal(owner+"a", cid, salt),
		"a controller with a space":          controlReveal(owner[:len(owner)-1]+" ", cid, salt),
		"a controller with a NUL byte":       controlReveal(owner[:len(owner)-1]+"\x00", cid, salt),
		"a controller and a line break":      controlReveal(owner+"\n", cid, salt),
		"a controller with a 1":              controlReveal(owner[:len(owner)-1]+"1", cid, salt),
		"a controller in upper case":         controlReveal("did:dimo:"+strings.ToUpper(owner[len("did:dimo:"):]), cid, salt),
		"a controller with two prefixes":     controlReveal("did:dimo:did:dimo:x", cid, salt),
		"text before the controller":         controlReveal("x"+owner, cid, salt),
		"a head that is no CID":              controlReveal(owner, "bafyreiprev", salt),
		"a SHA-1 multihash as the head":      controlReveal(owner, multihash.Multihash(sha1).B58String(), salt),
		"a SHA3-256 multihash as the head":   controlReveal(owner, multihash.Multihash(sha3).B58String(), salt),
		"no head":                            controlReveal(owner, "", salt),
		"a controlReveal salt too long":      controlReveal(owner, cid, base64.RawURLEncoding.EncodeToString(append(seq(0), 1))),
		"a controlReveal salt, a line break": controlReveal(owner, cid, salt[:42]+"\n"),
	}
	for name, r := range bad {
		update := with(update, func(o *Operation) { o.PQReveal, o.ControlReveal = r.PQReveal, r.ControlReveal })
		assert.ErrorIs(t, ValidateUpdate(update), ErrBadPQReveal, name)
		tomb := with(updateOfType(t, OpTypeTombstone), func(o *Operation) { o.PQReveal, o.ControlReveal = r.PQReveal, r.ControlReveal })
		assert.ErrorIs(t, ValidateUpdate(tomb), ErrBadPQReveal, "tombstone: "+name)
	}

	// Each row is refused for the reason it names: only its controller is
	// wrong in the first, only its head in the second.
	assert.ErrorContains(t, validateReveals(controlReveal(owner+"a", cid, salt)), "controlReveal.controller ")
	assert.ErrorContains(t, validateReveals(controlReveal(owner, "", salt)), "controlReveal.controllerHead ")

	// A salt that is not canonical is that as well, whichever check sees it: a
	// spare bit or a line break within the length, or padding past it. A short
	// salt has a canonical spelling, and is only a bad reveal.
	for name, c := range map[string]struct {
		salt      string
		canonical bool
	}{
		"spare bits":              {salt[:42] + "9", false},
		"a line break":            {salt[:42] + "\n", false},
		"padding":                 {salt + "=", false},
		"a CRLF at the end":       {salt + "\r\n", false},
		"a short one, spare bits": {base64.RawURLEncoding.EncodeToString(seq(0)[:31])[:41] + "9", false},
		"31 bytes":                {base64.RawURLEncoding.EncodeToString(seq(0)[:31]), true},
		"33 bytes":                {base64.RawURLEncoding.EncodeToString(append(seq(0), 1)), true},
	} {
		for kind, r := range map[string]*Operation{"pqReveal": pqReveal(pq, c.salt), "controlReveal": controlReveal(owner, cid, c.salt)} {
			err := ValidateUpdate(with(update, func(o *Operation) { o.PQReveal, o.ControlReveal = r.PQReveal, r.ControlReveal }))
			assert.ErrorIs(t, err, ErrBadPQReveal, "%s: %s", kind, name)
			assert.Equal(t, !c.canonical, errors.Is(err, ErrNonCanonical), "%s: %s: %v", kind, name, err)
		}
	}

	for name, r := range good {
		if name == "no reveal" {
			continue
		}
		edit := func(o *Operation) { o.PQReveal, o.ControlReveal = r.PQReveal, r.ControlReveal }
		assert.ErrorIs(t, ValidateCreate(with(genesis, edit), NetworkProd), ErrRevealOnGenesis, name)
		// Well formed, but no rule says yet what a reveal may do.
		assert.ErrorIs(t, ValidateUpdate(with(update, edit)), ErrPQNotYetAccepted, name)
		assert.ErrorIs(t, ValidateUpdate(with(updateOfType(t, OpTypeTombstone), edit)), ErrPQNotYetAccepted, name)
	}
	// A genesis with a reveal is refused as that, whatever else is wrong with
	// the reveal.
	assert.ErrorIs(t, ValidateCreate(with(genesis, func(o *Operation) {
		o.PQReveal, o.ControlReveal = good["pqReveal, ML-DSA-65"].PQReveal, good["controlReveal"].ControlReveal
	}), NetworkProd), ErrRevealOnGenesis)
}

func TestControlCommitmentIsCanonical(t *testing.T) {
	car := controlledGenesis(t)
	c := *car.ControlCommitment
	spare := func() string { // The last character holds 2 spare bits.
		alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		i := strings.IndexByte(alphabet, c[len(c)-1])
		return c[:len(c)-1] + string(alphabet[i|1])
	}()
	for name, bad := range map[string]string{"spare bits": spare, "49 characters": c[:49], "51 characters": c + "A"} {
		assert.ErrorIs(t, ValidateCreate(with(car, func(o *Operation) { o.ControlCommitment = &bad }), NetworkProd), ErrNonCanonical, name)
	}
}

func TestInvalidKeys(t *testing.T) {
	genesis, update := uncontrolled(t)
	k := genesis.RotationKeys[0]
	for name, bad := range map[string]string{"junk": "did:key:zNotAKey", "no key": "", "ML-DSA-44": mldsa44Key(t)} {
		for where, edit := range map[string]func(*Operation){
			"rotation key":        func(o *Operation) { o.RotationKeys = []string{k, bad} },
			"verification method": func(o *Operation) { o.VerificationMethods = map[string]string{"signing": k, "x": bad} },
		} {
			for _, err := range []error{ValidateCreate(with(genesis, edit), NetworkProd), ValidateUpdate(with(update, edit))} {
				require.ErrorIs(t, err, ErrInvalidKey, "%s %s", name, where)
				assert.Contains(t, err.Error(), where)
			}
		}
	}
}

// Rotation keys are all classical or all post-quantum. One class passes the
// rule: classical keys are accepted, and post-quantum ones reach the refusal
// that stands until their rules exist.
func TestEveryRotationKeyClassMix(t *testing.T) {
	_, p256a := generateTestKey(t)
	_, p256b := generateTestKey(t)
	k1, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	keys := map[string]string{
		"P-256": p256a, "another P-256": p256b, "secp256k1": didkey.NewSecp256k1Signer(k1).DIDKey(),
		"ML-DSA-65": pqSigner(t, mldsa.MLDSA65(), 0).DIDKey(), "ML-DSA-87": pqSigner(t, mldsa.MLDSA87(), 0).DIDKey(),
	}
	isPQ := func(name string) bool { return strings.HasPrefix(name, "ML-DSA") }
	genesis, update := uncontrolled(t)
	for a, ka := range keys {
		for b, kb := range keys {
			edit := func(o *Operation) { o.RotationKeys = []string{ka, kb} }
			for _, err := range []error{ValidateCreate(with(genesis, edit), NetworkProd), ValidateUpdate(with(update, edit))} {
				switch {
				case isPQ(a) != isPQ(b):
					assert.ErrorIs(t, err, ErrMixedRotationKeys, "%s and %s", a, b)
				case isPQ(a):
					assert.ErrorIs(t, err, ErrPQNotYetAccepted, "%s and %s", a, b)
				default:
					assert.NoError(t, err, "%s and %s", a, b)
				}
			}
		}
	}
	// The odd one out may come last.
	assert.ErrorIs(t, ValidateCreate(with(genesis, func(o *Operation) {
		o.RotationKeys = []string{p256a, p256b, keys["secp256k1"], keys["ML-DSA-65"]}
	}), NetworkProd), ErrMixedRotationKeys)
}

func TestCommitOnLockedDID(t *testing.T) {
	genesis, update := uncontrolled(t)
	locked := func(o *Operation) {
		o.RotationKeys, o.PQCommits = []string{pqSigner(t, mldsa.MLDSA65(), 0).DIDKey()}, testCommits(t, 0x20)
	}
	assert.ErrorIs(t, ValidateCreate(with(genesis, locked), NetworkProd), ErrCommitOnLockedDID)
	assert.ErrorIs(t, ValidateUpdate(with(update, locked)), ErrCommitOnLockedDID)
	// The same commitments on classical keys are what they are for.
	committed := func(o *Operation) { o.PQCommits = testCommits(t, 0x20) }
	assert.NoError(t, ValidateCreate(with(genesis, committed), NetworkProd))
}

// Every operation that breaks two rules reports the one the spec checks first
// (§4.5), which is what mirrors log and the vectors assert. Each row breaks
// its own rule and the next row's.
func TestCheckOrder(t *testing.T) {
	genesis, update := uncontrolled(t)
	pq := pqSigner(t, mldsa.MLDSA65(), 0).DIDKey()
	k := genesis.RotationKeys[0]
	type step struct {
		name string
		edit func(*Operation)
		want error
		text string
	}
	common := []step{
		{"pqCommits", func(o *Operation) { o.PQCommits = []string{"z" + strings.Repeat("2", 46)} }, ErrBadPQCommit, ""},
		{"ids", func(o *Operation) { o.Services = map[string]Service{"a b": {}} }, ErrBadID, ""},
		{"no pqCommits on a car", func(o *Operation) {
			o.ControlCommitment, o.VerificationMethods, o.PQCommits = ptr(testCommitment(t, "did:dimo:avis", 0)), nil, testCommits(t, 0)
		}, ErrPQCommitOnControlled, ""},
		{"keys decode", func(o *Operation) { o.RotationKeys = append(slices.Clone(o.RotationKeys), "did:key:zNotAKey") }, ErrInvalidKey, ""},
		{"single class", func(o *Operation) { o.RotationKeys = []string{k, pq} }, ErrMixedRotationKeys, ""},
		{"no pqCommits on a locked DID", func(o *Operation) {
			o.RotationKeys, o.PQCommits = []string{pq}, testCommits(t, 0)
		}, ErrCommitOnLockedDID, ""},
	}
	before := []step{
		{"limits", func(o *Operation) { o.AlsoKnownAs = []string{strings.Repeat("a", MaxOperationBytes)} }, ErrOperationTooLarge, ""},
		{"alg", func(o *Operation) { o.Alg = "none" }, ErrUnknownAlg, ""},
		{"sig", func(o *Operation) { o.Sig += "=" }, ErrNonCanonical, ""},
		{"network", func(o *Operation) { o.Network = "const9" }, ErrNetwork, ""},
		{"type shape", func(o *Operation) { o.RevokeSince = ptr("x") }, nil, "revokeSince"},
	}
	reveal := func(o *Operation) { o.PQReveal = &PQReveal{Key: k, Salt: testSalt(0)} }

	check := func(t *testing.T, base *Operation, validate func(*Operation) error, steps []step) {
		for i, s := range steps {
			op := with(base, func(o *Operation) {
				if i+1 < len(steps) {
					steps[i+1].edit(o)
				}
				s.edit(o)
			})
			err := validate(op)
			if s.want != nil {
				assert.ErrorIs(t, err, s.want, s.name)
			} else {
				assert.ErrorContains(t, err, s.text, s.name)
			}
		}
	}
	t.Run("create", func(t *testing.T) {
		steps := append(slices.Clone(before), step{"reveal", reveal, ErrRevealOnGenesis, ""})
		check(t, genesis, func(o *Operation) error { return ValidateCreate(o, NetworkProd) }, append(steps, common...))
	})
	t.Run("update", func(t *testing.T) {
		steps := append(slices.Clone(before), common[0], step{"reveal", reveal, ErrBadPQReveal, ""})
		check(t, update, ValidateUpdate, append(steps, common[1:]...))
	})
	t.Run("tombstone", func(t *testing.T) {
		state := func(o *Operation) { o.RotationKeys = []string{k} }
		check(t, updateOfType(t, OpTypeTombstone), ValidateUpdate, append(slices.Clone(before),
			step{"tombstone fields", state, ErrTombstoneState, ""}, step{"reveal", reveal, ErrBadPQReveal, ""}))
	})
}

func TestVerifyOperationSignatureKeys(t *testing.T) {
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p256, err := didkey.NewECDSASigner(raw)
	require.NoError(t, err)
	k256 := p256.DIDKey()
	_, other256 := generateTestKey(t)
	k1priv, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	k1 := didkey.NewSecp256k1Signer(k1priv)
	pq := pqSigner(t, mldsa.MLDSA65(), 0)
	pq87 := pqSigner(t, mldsa.MLDSA87(), 0)
	body := func() *Operation {
		return &Operation{Type: OpTypeCreate, RotationKeys: []string{k256}, VerificationMethods: map[string]string{"signing": k256}}
	}

	// The key that verified comes back, wherever it is in the list.
	for _, s := range []didkey.Signer{p256, k1, pq, pq87} {
		op := sign(t, s, body())
		key, err := VerifyOperationSignature(op, []string{other256, k256, k1.DIDKey(), pq.DIDKey(), pq87.DIDKey()})
		require.NoError(t, err, s.Algorithm())
		assert.Equal(t, s.DIDKey(), key.DIDKey())
	}

	op := sign(t, p256, body())
	m, err := op.SigningBytes()
	require.NoError(t, err)
	unframed, err := dimocrypto.SignOperation(raw, m)
	require.NoError(t, err)
	if _, err := didkey.CheckSignature(didkey.AlgES256, unframed); err != nil {
		unframed = flipS(t, unframed) // Low-S, so that only the framing is wrong.
	}
	for name, c := range map[string]struct {
		op   *Operation
		keys []string
		want error
	}{
		"no key at all":                 {op, nil, ErrNoKeyForAlg},
		"no key of that alg":            {op, []string{k1.DIDKey(), pq.DIDKey()}, ErrNoKeyForAlg},
		"65 keys, alg 87":               {sign(t, pq87, body()), []string{pq.DIDKey()}, ErrNoKeyForAlg},
		"another key of that alg":       {op, []string{other256, k1.DIDKey()}, ErrBadSignature},
		"alg changed after signing":     {with(op, func(o *Operation) { o.Alg = didkey.AlgES256K }), []string{k256, k1.DIDKey()}, ErrBadSignature},
		"operation changed after":       {with(op, func(o *Operation) { o.AlsoKnownAs = []string{"x"} }), []string{k256}, ErrBadSignature},
		"network added after":           {with(op, func(o *Operation) { o.Network = "const1" }), []string{k256}, ErrBadSignature},
		"high s":                        {with(op, func(o *Operation) { o.Sig = flipS(t, o.Sig) }), []string{k256}, ErrNonCanonical},
		"signed for another purpose":    {signUnder(t, p256, didkey.DomainSignIn, body()), []string{k256}, ErrBadSignature},
		"ML-DSA for another purpose":    {signUnder(t, pq, didkey.DomainSignIn, body()), []string{pq.DIDKey()}, ErrBadSignature},
		"signed unframed, as before v2": {with(op, func(o *Operation) { o.Sig = unframed }), []string{k256}, ErrBadSignature},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := VerifyOperationSignature(c.op, c.keys)
			assert.ErrorIs(t, err, c.want)
			assert.Nil(t, key)
		})
	}
}

func signUnder(t *testing.T, s didkey.Signer, domain string, op *Operation) *Operation {
	t.Helper()
	op.Alg = s.Algorithm()
	m, err := op.SigningBytes()
	require.NoError(t, err)
	op.Sig, err = s.SignDomain(context.Background(), domain, m)
	require.NoError(t, err)
	return op
}

// flipS turns an ES256 signature into its other valid form.
func flipS(t *testing.T, sig string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	require.NoError(t, err)
	s := new(big.Int).SetBytes(raw[32:])
	s.Sub(elliptic.P256().Params().N, s).FillBytes(raw[32:])
	return base64.RawURLEncoding.EncodeToString(raw)
}

// The sentinels other packages define are the same values here, so errors.Is
// holds whichever name a caller matches.
func TestSharedSentinels(t *testing.T) {
	assert.Same(t, didkey.ErrUnknownAlg, ErrUnknownAlg)
	assert.Same(t, didkey.ErrNonCanonical, ErrNonCanonical)
	assert.Same(t, didkey.ErrBadSignature, ErrBadSignature)
	assert.Same(t, pqcommit.ErrBadPQCommit, ErrBadPQCommit)
	assert.Same(t, strictjson.ErrUnknownField, ErrUnknownField)
}
