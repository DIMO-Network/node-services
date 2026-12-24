package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const carDID = "did:dimo:car1"

// carDirectory serves one controlled car at era 0 whose rotation key is
// rotationKey, and records submitted operations.
func carDirectory(t *testing.T, rotationKey string) (*client.Client, *[]*did.Operation) {
	t.Helper()
	_, commitment, err := newCommitment("did:dimo:fleet", 0, false)
	require.NoError(t, err)
	head := did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{rotationKey}, Services: map[string]did.Service{}, ControlCommitment: &commitment}
	return carDirectoryAt(t, head, control.Era{Number: 0, Commitment: commitment})
}

// carDirectoryAt serves one controlled car whose head operation is head and
// whose current era is cur, and records submitted operations. --to DIDs
// did:dimo:buyer, did:dimo:fleet and did:dimo:second resolve; did:dimo:gone is
// deactivated.
func carDirectoryAt(t *testing.T, head did.Operation, cur control.Era) (*client.Client, *[]*did.Operation) {
	t.Helper()
	var ops []*did.Operation
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/control"):
			_ = json.NewEncoder(w).Encode(control.State{DID: carDID, Eras: []control.Era{cur}})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/log/audit"):
			_ = json.NewEncoder(w).Encode([]map[string]any{{"cid": "bafyprev", "operation": head}})
		case r.Method == http.MethodGet && (r.URL.Path == "/did:dimo:buyer" || r.URL.Path == "/did:dimo:fleet" || r.URL.Path == "/did:dimo:second"):
			_ = json.NewEncoder(w).Encode(did.DIDDocument{ID: strings.TrimPrefix(r.URL.Path, "/"), AlsoKnownAs: []string{}})
		case r.Method == http.MethodGet && r.URL.Path == "/did:dimo:gone":
			http.Error(w, `{"error":"deactivated"}`, http.StatusGone)
		case r.Method == http.MethodPost:
			ops = append(ops, readOp(t, r))
			_, _ = w.Write([]byte(`{"did":"` + carDID + `","cid":"bafynew"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return client.New(srv.URL), &ops
}

// sale is a transfer of carDID to did:dimo:buyer with the given custody key
// and acceptance.
func sale(newKey, proof string) transferArgs {
	return transferArgs{Car: carDID, To: "did:dimo:buyer", NewKey: newKey, Proof: proof}
}

func TestTransfer_TurnkeyNeedsTheNewControllersKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	f := newFakeTurnkey(t, 0)
	c, ops := carDirectory(t, f.didKeyAt(t, "m/44'/60'/0'/0/0"))

	err := executeTransfer(context.Background(), c, tkFlags(f, false), sale("", ""), &bytes.Buffer{})
	require.Error(t, err)
	assert.Equal(t, "a Turnkey transfer needs --new-custody-key from the new controller", err.Error())
	assert.Empty(t, *ops)
	assert.Empty(t, f.created)
}

func TestTransfer_TurnkeyUsesTheGivenKeyAndCreatesNoAccount(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	f := newFakeTurnkey(t, 0)
	old := f.didKeyAt(t, "m/44'/60'/0'/0/0")
	c, ops := carDirectory(t, old)
	buyer, err := newFileSignerK1()
	require.NoError(t, err)
	buyerKey := buyer.DIDKey()
	proof := custodyProofBy(t, buyer, carDID, "did:dimo:buyer", 1)

	require.NoError(t, executeTransfer(context.Background(), c, tkFlags(f, false), sale(buyerKey, proof), &bytes.Buffer{}))
	require.Len(t, *ops, 1)
	op := (*ops)[0]
	assert.Equal(t, []string{buyerKey}, op.RotationKeys)
	assert.Equal(t, did.OpTypeTransfer, op.Type)
	assert.Empty(t, f.created, "no account is created in the sending org's wallet")
	verifyOp(t, old, op)
}

func TestTransfer_FilePathStillGeneratesAKeyAndAcceptsAGivenOne(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cur, err := newFileSignerNew()
	require.NoError(t, err)
	require.NoError(t, SaveKey(carDID, cur.key))
	c, ops := carDirectory(t, cur.DIDKey())

	require.NoError(t, executeTransfer(context.Background(), c, &turnkeyFlags{}, sale("", ""), &bytes.Buffer{}))
	generated := (*ops)[0].RotationKeys[0]
	assert.NotEqual(t, cur.DIDKey(), generated)
	saved, err := LoadKey(carDID)
	require.NoError(t, err)
	got, _ := newFileSigner(saved)
	assert.Equal(t, generated, got.DIDKey(), "the generated key is the one in the keystore now")

	// Given a key, the file path uses it and keeps its own keystore entry.
	cur2, _ := newFileSignerNew()
	require.NoError(t, SaveKey(carDID, cur2.key))
	c, ops = carDirectory(t, cur2.DIDKey())
	buyer, err := newFileSignerNew()
	require.NoError(t, err)
	require.NoError(t, executeTransfer(context.Background(), c, &turnkeyFlags{},
		sale(buyer.DIDKey(), custodyProofBy(t, buyer, carDID, "did:dimo:buyer", 1)), &bytes.Buffer{}))
	assert.Equal(t, []string{buyer.DIDKey()}, (*ops)[0].RotationKeys)

	// A v1 proof: the seller made the buyer's opening and keeps it, as before.
	opening, err := LoadOpening(carDID)
	require.NoError(t, err)
	assert.Equal(t, "did:dimo:buyer", opening.Controller)
	assert.Equal(t, uint64(1), opening.Era)
	require.NoError(t, control.Verify(*(*ops)[0].ControlCommitment, *opening))
}

// custodyProofBy is the buyer's acceptance of custody: their new key's
// signature over the car, the new controller and the next era.
func custodyProofBy(t *testing.T, s opSigner, car, to string, era uint64) string {
	t.Helper()
	proof, err := s.SignDomain(context.Background(), didkey.DomainCustody, custodyAcceptance(car, to, era))
	require.NoError(t, err)
	return proof
}

// The text a custody proof signs is fixed: a header naming what it is, then
// the car, the new controller and the era the transfer starts.
func TestCustodyAcceptance_Text(t *testing.T) {
	assert.Equal(t, "DIMO custody acceptance v1\nCar: did:dimo:car1\nTo: did:dimo:buyer\nEra: 7",
		string(custodyAcceptance("did:dimo:car1", "did:dimo:buyer", 7)))
}

// R3-F3: the new custody key becomes the only key that can ever sign for the
// car again, so a given key must come with proof that its holder accepts this
// transfer: a signature by it over the car, --to and the next era. A typo, a
// shifted CSV column, a proof for another car, controller or era, or a key
// nobody proved all stop before anything is signed.
func TestTransfer_NewCustodyKeyNeedsItsHoldersProof(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cur, err := newFileSignerNew()
	require.NoError(t, err)
	require.NoError(t, SaveKey(carDID, cur.key))
	buyer, err := newFileSignerK1()
	require.NoError(t, err)
	other, err := newFileSignerK1()
	require.NoError(t, err)
	good := custodyProofBy(t, buyer, carDID, "did:dimo:buyer", 1)

	// A one-character typo that still decodes as a did:key.
	typo := ""
	for i := len(buyer.DIDKey()) - 1; i > len("did:key:z"); i-- {
		for _, ch := range "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz" {
			k := buyer.DIDKey()[:i] + string(ch) + buyer.DIDKey()[i+1:]
			if k == buyer.DIDKey() {
				continue
			}
			if _, err := dimocrypto.DecodeDIDKey(k); err == nil {
				typo = k
				break
			}
		}
		if typo != "" {
			break
		}
	}
	require.NotEmpty(t, typo)

	for name, tc := range map[string]struct{ key, proof, want string }{
		"no proof":        {buyer.DIDKey(), "", "--new-custody-proof"},
		"typo in the key": {typo, good, "custody proof"},
		"another's proof": {buyer.DIDKey(), custodyProofBy(t, other, carDID, "did:dimo:buyer", 1), "custody proof"},
		"another car":     {buyer.DIDKey(), custodyProofBy(t, buyer, "did:dimo:car2", "did:dimo:buyer", 1), "custody proof"},
		"another to":      {buyer.DIDKey(), custodyProofBy(t, buyer, carDID, "did:dimo:fleet", 1), "custody proof"},
		"another era":     {buyer.DIDKey(), custodyProofBy(t, buyer, carDID, "did:dimo:buyer", 2), "custody proof"},
		"garbage":         {buyer.DIDKey(), "not-a-signature", "custody proof"},
	} {
		c, ops := carDirectory(t, cur.DIDKey())
		err := executeTransfer(context.Background(), c, &turnkeyFlags{}, sale(tc.key, tc.proof), &bytes.Buffer{})
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.want, name)
		assert.Empty(t, *ops, "%s: nothing submitted", name)
	}

	// Through Turnkey too, and before Turnkey signs anything.
	f := newFakeTurnkey(t, 0)
	c, ops := carDirectory(t, f.didKeyAt(t, "m/44'/60'/0'/0/0"))
	err = executeTransfer(context.Background(), c, tkFlags(f, false), sale(buyer.DIDKey(), ""), &bytes.Buffer{})
	require.Error(t, err)
	assert.Empty(t, *ops)
	assert.Zero(t, f.signed, "the custody key never signed")
}

// R3-F3: --to must be a DID the directory holds, live.
func TestTransfer_ResolvesTo(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cur, err := newFileSignerNew()
	require.NoError(t, err)
	require.NoError(t, SaveKey(carDID, cur.key))
	for to, want := range map[string]string{
		"did:dimo:nobody": "not in the directory",
		"did:dimo:gone":   "deactivated",
	} {
		c, ops := carDirectory(t, cur.DIDKey())
		err := executeTransfer(context.Background(), c, &turnkeyFlags{}, transferArgs{Car: carDID, To: to}, &bytes.Buffer{})
		require.Error(t, err, to)
		assert.Contains(t, err.Error(), want, to)
		assert.Empty(t, *ops, to)
	}
}

// dimocli custody-proof is how the buyer makes the proof from a key file,
// P-256 or secp256k1; --generate makes the file (0600) and refuses to
// overwrite one.
func TestCustodyProof_FromAKeyFile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	path := dir + "/custody.json"
	key, proof, err := executeCustodyProof(path, true, carDID, custodyAcceptance(carDID, "did:dimo:buyer", 1))
	require.NoError(t, err)
	require.NoError(t, verifyCustodyProof(key, proof, carDID, "did:dimo:buyer", 1))
	fi, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

	_, _, err = executeCustodyProof(path, true, carDID, custodyAcceptance(carDID, "did:dimo:buyer", 1))
	assert.Error(t, err, "--generate never overwrites a key")

	again, proof2, err := executeCustodyProof(path, false, carDID, custodyAcceptance(carDID, "did:dimo:fleet", 3))
	require.NoError(t, err)
	assert.Equal(t, key, again, "the same key file, the same key")
	require.NoError(t, verifyCustodyProof(key, proof2, carDID, "did:dimo:fleet", 3))

	// A secp256k1 key file, as the keystore writes for an org root.
	k1, err := newFileSignerK1()
	require.NoError(t, err)
	k1Path := dir + "/k1.json"
	require.NoError(t, writeK1Key(k1Path, "did:dimo:buyer", k1.k1))
	got, proof3, err := executeCustodyProof(k1Path, false, carDID, custodyAcceptance(carDID, "did:dimo:buyer", 1))
	require.NoError(t, err)
	assert.Equal(t, k1.DIDKey(), got)
	require.NoError(t, verifyCustodyProof(got, proof3, carDID, "did:dimo:buyer", 1))

	// The seller's transfer takes what the buyer printed.
	cur, err := newFileSignerNew()
	require.NoError(t, err)
	require.NoError(t, SaveKey(carDID, cur.key))
	c, ops := carDirectory(t, cur.DIDKey())
	require.NoError(t, executeTransfer(context.Background(), c, &turnkeyFlags{}, sale(got, proof3), &bytes.Buffer{}))
	assert.Equal(t, []string{got}, (*ops)[0].RotationKeys)
}

// erasableHead is a car's head after an erasable sale: the transfer carries
// the marker, and is the head until the next operation.
func erasableHead(t *testing.T, rotationKey string) (did.Operation, control.Era) {
	t.Helper()
	_, commitment, err := newCommitment("did:dimo:fleet", 3, false)
	require.NoError(t, err)
	start := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	at := start.Format(time.RFC3339)
	head := did.Operation{
		Type: did.OpTypeTransfer, RotationKeys: []string{rotationKey}, AlsoKnownAs: []string{},
		Services:          map[string]did.Service{control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable}},
		ControlCommitment: &commitment, EffectiveAt: &at,
	}
	return head, control.Era{Number: 3, Start: &start, Commitment: commitment}
}

// directoryAccepts checks op the way the directory does on submission: its
// shape, the prior-era marker rule, the transition from head and the
// signature by head's custody key.
func directoryAccepts(t *testing.T, head did.Operation, cur control.Era, op *did.Operation) {
	t.Helper()
	require.NoError(t, did.ValidateUpdate(op))
	require.NoError(t, did.ValidateTransferMarker(op, &head))
	require.NoError(t, did.ValidateTransition(&head, &control.State{DID: carDID, Eras: []control.Era{cur}}, op, time.Now()))
	verifyOp(t, head.RotationKeys[0], op)
}

// P2: a transfer always writes the seller's choice explicitly, and the
// default is protected, even when the head is an earlier erasable sale whose
// marker it would otherwise copy.
func TestTransfer_ProtectedByDefault(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cur, err := newFileSignerNew()
	require.NoError(t, err)
	require.NoError(t, SaveKey(carDID, cur.key))

	head, era := erasableHead(t, cur.DIDKey())
	c, ops := carDirectoryAt(t, head, era)
	require.NoError(t, executeTransfer(context.Background(), c, &turnkeyFlags{}, sale("", ""), &bytes.Buffer{}))
	require.Len(t, *ops, 1)
	op := (*ops)[0]
	assert.Equal(t, map[string]did.Service{
		control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraProtected},
	}, op.Services)
	directoryAccepts(t, head, era, op)

	// From a car that never sold, too.
	require.NoError(t, SaveKey(carDID, cur.key))
	c, ops = carDirectory(t, cur.DIDKey())
	require.NoError(t, executeTransfer(context.Background(), c, &turnkeyFlags{}, sale("", ""), &bytes.Buffer{}))
	assert.Equal(t, control.PriorEraProtected, (*ops)[0].Services[control.PriorEraServiceID].Endpoint)
	assert.Len(t, (*ops)[0].Services, 1)
}

// P2: --erasable is the seller's consent, signed into the sale, that the
// buyer's later hard delete reaches the eras before it.
func TestTransfer_ErasableWritesMarker(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cur, err := newFileSignerNew()
	require.NoError(t, err)
	require.NoError(t, SaveKey(carDID, cur.key))
	_, commitment, err := newCommitment("did:dimo:fleet", 0, false)
	require.NoError(t, err)
	head := did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{cur.DIDKey()}, AlsoKnownAs: []string{},
		Services: map[string]did.Service{}, ControlCommitment: &commitment}
	era := control.Era{Number: 0, Commitment: commitment}

	c, ops := carDirectoryAt(t, head, era)
	args := sale("", "")
	args.Erasable = true
	require.NoError(t, executeTransfer(context.Background(), c, &turnkeyFlags{}, args, &bytes.Buffer{}))
	require.Len(t, *ops, 1)
	op := (*ops)[0]
	assert.Equal(t, map[string]did.Service{
		control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable},
	}, op.Services)
	directoryAccepts(t, head, era, op)
}

// P2: a transfer stops copying the car's services. The directory takes the
// marker only alone on a transfer, so any other service the car carries is
// dropped, and one line on stdout names what was.
func TestTransfer_DropsOtherServices(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cur, err := newFileSignerNew()
	require.NoError(t, err)
	_, commitment, err := newCommitment("did:dimo:fleet", 0, false)
	require.NoError(t, err)
	head := did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{cur.DIDKey()}, AlsoKnownAs: []string{},
		Services: map[string]did.Service{
			"other": {Type: "Other", Endpoint: "https://example.com"},
			"zeta":  {Type: "Zeta", Endpoint: "https://zeta.example.com"},
		}, ControlCommitment: &commitment}
	era := control.Era{Number: 0, Commitment: commitment}

	for _, erasable := range []bool{false, true} {
		require.NoError(t, SaveKey(carDID, cur.key))
		c, ops := carDirectoryAt(t, head, era)
		args := sale("", "")
		args.Erasable = erasable
		var out bytes.Buffer
		require.NoError(t, executeTransfer(context.Background(), c, &turnkeyFlags{}, args, &out))
		require.Len(t, *ops, 1)
		op := (*ops)[0]
		mode := control.PriorEraProtected
		if erasable {
			mode = control.PriorEraErasable
		}
		assert.Equal(t, map[string]did.Service{
			control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: mode},
		}, op.Services, "only the marker")
		directoryAccepts(t, head, era, op)

		var notes []string
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.Contains(line, "other") {
				notes = append(notes, line)
			}
		}
		require.Len(t, notes, 1, "one line names the dropped services: %s", out.String())
		assert.Contains(t, notes[0], `"other"`)
		assert.Contains(t, notes[0], `"zeta"`)
		assert.Contains(t, notes[0], "dropped")
	}

	// A car with no other service gets no note.
	require.NoError(t, SaveKey(carDID, cur.key))
	head.Services = map[string]did.Service{}
	c, _ := carDirectoryAt(t, head, era)
	var out bytes.Buffer
	require.NoError(t, executeTransfer(context.Background(), c, &turnkeyFlags{}, sale("", ""), &out))
	assert.NotContains(t, out.String(), "dropped")
}

// S1/S4: the buyer makes its own opening and sends its commitment with an
// acceptance v2 binding it. The seller verifies the v2 proof against that
// commitment, kind transfer and the next era, uses the commitment as given,
// and writes no opening: it is the buyer's.
func TestTransfer_V2ProofUsesTheBuyersCommitment(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cur, err := newFileSignerNew()
	require.NoError(t, err)
	buyer, err := newFileSignerK1()
	require.NoError(t, err)
	_, commitment, err := newCommitment("did:dimo:buyer", 1, false)
	require.NoError(t, err)
	_, otherCommitment, err := newCommitment("did:dimo:buyer", 1, false)
	require.NoError(t, err)
	v2 := func(era uint64, kind, commitment string) string {
		proof, err := buyer.SignDomain(context.Background(), didkey.DomainCustody, custodyAcceptanceV2(carDID, "did:dimo:buyer", era, kind, commitment))
		require.NoError(t, err)
		return proof
	}
	offer := func(proof, commitment string) transferArgs {
		a := sale(buyer.DIDKey(), proof)
		a.Commitment = commitment
		return a
	}

	require.NoError(t, SaveKey(carDID, cur.key))
	c, ops := carDirectory(t, cur.DIDKey())
	args := offer(v2(1, custodyKindTransfer, commitment), commitment)
	args.Erasable = true
	require.NoError(t, executeTransfer(context.Background(), c, &turnkeyFlags{}, args, &bytes.Buffer{}))
	require.Len(t, *ops, 1)
	op := (*ops)[0]
	assert.Equal(t, commitment, *op.ControlCommitment, "the buyer's commitment, as given")
	assert.Equal(t, []string{buyer.DIDKey()}, op.RotationKeys)
	assert.Equal(t, control.PriorEraErasable, op.Services[control.PriorEraServiceID].Endpoint)
	_, err = LoadOpening(carDID)
	assert.ErrorIs(t, err, os.ErrNotExist, "the seller writes no opening for the buyer")
	verifyOp(t, cur.DIDKey(), op)

	for name, tc := range map[string]struct {
		args transferArgs
		want string
	}{
		"a v1 proof with a commitment": {offer(custodyProofBy(t, buyer, carDID, "did:dimo:buyer", 1), commitment), "custody proof"},
		"kind move":                    {offer(v2(1, custodyKindMove, commitment), commitment), "custody proof"},
		"another commitment":           {offer(v2(1, custodyKindTransfer, otherCommitment), commitment), "custody proof"},
		"the current era":              {offer(v2(0, custodyKindTransfer, commitment), commitment), "custody proof"},
		"a malformed commitment":       {offer(v2(1, custodyKindTransfer, "c1:nope"), "c1:nope"), "--commitment"},
		"a commitment without a key":   {transferArgs{Car: carDID, To: "did:dimo:buyer", Commitment: commitment}, "--new-custody-key"},
		"a public opening": {func() transferArgs {
			a := offer(v2(1, custodyKindTransfer, commitment), commitment)
			a.Public = true
			return a
		}(), "--public-opening"},
	} {
		require.NoError(t, SaveKey(carDID, cur.key))
		c, ops := carDirectory(t, cur.DIDKey())
		err := executeTransfer(context.Background(), c, &turnkeyFlags{}, tc.args, &bytes.Buffer{})
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.want, name)
		assert.Empty(t, *ops, "%s: nothing submitted", name)
	}
}
