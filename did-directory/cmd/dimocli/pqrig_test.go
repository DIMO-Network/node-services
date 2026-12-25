package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/server"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui/signuitest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/kmssigner"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rig is a registry in this process, with its whole HTTP server, and dimocli's pq and op
// commands as a person runs them against it. Both go by the rig's clock.
type rig struct {
	t   *testing.T
	fx  *storetest.Fixture
	st  *store.MemoryStore
	url string
	dir string // for the files of the person

	kms      *fakeKMS
	stdin    string // what the person types
	terminal bool
	outTerm  bool // stdout is a terminal too

	mu    sync.Mutex
	clock time.Time
	// hook sees each request before the registry does, and answers it if it returns true.
	hook func(w http.ResponseWriter, r *http.Request) bool

	// secrets are what no command may print.
	secrets [][]byte
}

type ran struct {
	stdout, stderr string
	err            error
}

func newRig(t *testing.T) *rig {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DIMO_VERBOSE", "")
	r := &rig{t: t, fx: storetest.New(t), dir: t.TempDir(), kms: &fakeKMS{},
		clock: time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)}
	opts := r.fx.Options()
	opts.Now = r.now
	var err error
	r.st, err = store.NewMemoryStore(opts)
	require.NoError(t, err)
	_, err = r.st.ApplyEntry(context.Background(), r.fx.First, false)
	require.NoError(t, err)
	registry := adaptor.FiberApp(server.New(&config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 100}, r.st, zerolog.Nop()))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		hook := r.hook
		r.mu.Unlock()
		if hook != nil && hook(w, req) {
			return
		}
		registry(w, req)
	}))
	t.Cleanup(srv.Close)
	r.url = srv.URL
	t.Setenv("DIRECTORY_URL", srv.URL)
	return r
}

func (r *rig) now() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.clock
}

func (r *rig) wait(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clock = r.clock.Add(d)
}

func (r *rig) onRequest(hook func(w http.ResponseWriter, req *http.Request) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hook = hook
}

// sunsetIn sets a sunset that comes in d.
func (r *rig) sunsetIn(d time.Duration) string {
	r.t.Helper()
	value := r.now().Add(d).Format("2006-01-02T15:04:05Z")
	_, err := r.st.ApplyEntry(context.Background(), r.fx.Sign(did.KindSunset, &value, nil, nil), false)
	require.NoError(r.t, err)
	return value
}

// run runs `dimocli <args>` and checks that it prints no secret, and nothing that a
// terminal would take for more than text.
func (r *rig) run(args ...string) ran {
	r.t.Helper()
	var out, errOut bytes.Buffer
	var in io.Reader = strings.NewReader(r.stdin)
	if r.terminal {
		in = io.TeeReader(in, &errOut) // It shows what is typed.
	}
	tool := &signTool{prompt: signui.Prompt{In: in, Terminal: r.terminal, Out: &errOut},
		stdout: &out, stderr: &errOut, outTerminal: r.outTerm, now: r.now,
		kms: func(_ context.Context, region string) (kmssigner.API, error) {
			r.kms.regions = append(r.kms.regions, region)
			return r.kms, r.kms.openErr
		}}
	var err error
	switch args[0] {
	case "pq":
		err = tool.pq(context.Background(), args[1:])
	case "op":
		err = tool.op(context.Background(), args[1:])
	default:
		r.t.Fatalf("the rig does not run %s", args[0])
	}
	res := ran{out.String(), errOut.String(), err}
	all := res.stdout + res.stderr
	shown := res.stderr
	if err != nil {
		all += err.Error()
		shown += errorText(err)
	}
	if strings.Count(res.stdout, "\n") > 1 { // One line is for a program.
		shown += res.stdout
	}
	signuitest.Check(r.t, shown)
	signuitest.Narrow(r.t, shown)
	signuitest.Printable(r.t, res.stdout)
	for _, s := range r.secrets {
		for _, form := range []string{hex.EncodeToString(s), base64.StdEncoding.EncodeToString(s), base64.RawURLEncoding.EncodeToString(s), string(s)} {
			require.NotContains(r.t, all, form, "%v prints a secret", args)
		}
	}
	return res
}

// shows and showsNot look for a text whatever the rows that it is broken into.
func shows(t *testing.T, text, want string, msg ...any) {
	t.Helper()
	if !strings.Contains(signuitest.Squeeze(text), signuitest.Squeeze(want)) {
		assert.Fail(t, fmt.Sprintf("%q is not in:\n%s", want, text), msg...)
	}
}

func showsNot(t *testing.T, text, absent string, msg ...any) {
	t.Helper()
	if strings.Contains(signuitest.Squeeze(text), signuitest.Squeeze(absent)) {
		assert.Fail(t, fmt.Sprintf("%q is in:\n%s", absent, text), msg...)
	}
}

func (r *rig) ok(args ...string) ran {
	r.t.Helper()
	res := r.run(args...)
	require.NoError(r.t, res.err, res.stderr)
	return res
}

// refused runs a command that must fail, say each of want, and change nothing in the
// registry.
func (r *rig) refused(args []string, want ...string) ran {
	r.t.Helper()
	before, err := r.st.HeadSeq(context.Background())
	require.NoError(r.t, err)
	res := r.run(args...)
	require.Error(r.t, res.err, res.stderr)
	for _, w := range want {
		shows(r.t, res.err.Error(), w)
	}
	after, err := r.st.HeadSeq(context.Background())
	require.NoError(r.t, err)
	assert.Equal(r.t, before, after, "nothing is stored")
	return res
}

func (r *rig) path(name string) string { return filepath.Join(r.dir, name) }

// file writes v as JSON, or as it is if it is a string, for a command to read.
func (r *rig) file(name string, v any) string {
	r.t.Helper()
	text, ok := v.(string)
	if !ok {
		raw, err := json.Marshal(v)
		require.NoError(r.t, err)
		text = string(raw)
	}
	require.NoError(r.t, os.WriteFile(r.path(name), []byte(text), 0o600))
	return r.path(name)
}

// walletOf is a P-256 key that is always the same for one byte.
func walletOf(t *testing.T, b byte) *fileSigner {
	t.Helper()
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{b}, 32))
	require.NoError(t, err)
	s, err := newFileSigner(key)
	require.NoError(t, err)
	return s
}

// pqKey is an ML-DSA-65 key that is always the same for one byte.
func pqKey(t *testing.T, b byte) *fileSigner {
	t.Helper()
	s, err := newSeedSigner(mldsa.MLDSA65(), bytes.Repeat([]byte{b}, 32))
	require.NoError(t, err)
	return s
}

// pqFile is the key file of pqKey(b), whose seed no command may print from now on.
func (r *rig) pqFile(b byte) string {
	r.t.Helper()
	seed := bytes.Repeat([]byte{b}, 32)
	path := r.path("key-" + hex.EncodeToString(seed[:1]) + ".json")
	if _, err := os.Stat(path); err == nil {
		return path
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	require.NoError(r.t, err)
	_, err = writePQKey(path, key)
	require.NoError(r.t, err)
	r.secrets = append(r.secrets, seed)
	return path
}

// submit signs op with s and gives it to the registry, which must take it. It returns
// the DID.
func (r *rig) submit(s didkey.Signer, d string, op *did.Operation) string {
	r.t.Helper()
	optest.Sign(r.t, s, op)
	if d == "" {
		var err error
		d, err = did.DeriveFromGenesis(op)
		require.NoError(r.t, err)
	}
	_, err := client.New(r.url).Submit(context.Background(), d, op)
	require.NoError(r.t, err)
	return d
}

func person(rotation string, commits ...string) *did.Operation {
	return &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{rotation}, PQCommits: commits, AlsoKnownAs: []string{},
		VerificationMethods: map[string]string{"signing": rotation}, Services: map[string]did.Service{}}
}

// person makes a person's DID whose keystore key is wallet.
func (r *rig) person(wallet *fileSigner, commits ...string) string {
	r.t.Helper()
	d := r.submit(wallet, "", person(wallet.DIDKey(), commits...))
	require.NoError(r.t, SaveKey(d, wallet.key))
	return d
}

// lockedPerson makes a person's DID that is locked to key.
func (r *rig) lockedPerson(key didkey.Signer) string {
	r.t.Helper()
	return r.submit(key, "", person(key.DIDKey()))
}

// car makes a car of a controller, whose keystore key is custody and whose opening is
// dimocli's record. It returns the opening.
func (r *rig) car(custody didkey.Signer, controller string) (string, control.Opening) {
	r.t.Helper()
	o := control.Opening{Controller: controller, Salt: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))}
	c, err := control.Commit(o)
	require.NoError(r.t, err)
	d := r.submit(custody, "", &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{custody.DIDKey()}, AlsoKnownAs: []string{},
		Services: map[string]did.Service{}, ControlCommitment: &c})
	if f, ok := custody.(*fileSigner); ok && f.key != nil {
		require.NoError(r.t, SaveKey(d, f.key))
	}
	return d, o
}

func (r *rig) head(d string) *store.OperationRecord {
	r.t.Helper()
	rec, err := r.st.GetLatest(context.Background(), d)
	require.NoError(r.t, err)
	return rec
}

func (r *rig) state(d string) did.State {
	r.t.Helper()
	return did.StateOf(&r.head(d).Operation)
}

// next is an operation that changes nothing of d, for a test to change.
func (r *rig) next(d string) *did.Operation {
	r.t.Helper()
	rec := r.head(d)
	op := rec.Operation
	op.Type, op.Network, op.PQReveal, op.ControlReveal, op.EffectiveAt, op.RevokeSince = did.OpTypeCreate, "", nil, nil, nil, nil
	op.Services, op.Prev, op.Alg, op.Sig = withoutPriorEra(op.Services), &rec.CID, "", ""
	return &op
}

// fakeKMS holds ML-DSA keys by their ARNs. Like KMS it signs a mu, and refuses anything
// else for such a key.
type fakeKMS struct {
	keys    map[string]*mldsa.PrivateKey
	openErr error // of the client itself
	keyErr  error // GetPublicKey's
	signErr error

	regions []string
	signed  []*kms.SignInput
}

const testARN = "arn:aws:kms:eu-central-1:111122223333:key/"

// kmsKey puts the key of pqKey(b) into KMS, and returns its ARN.
func (r *rig) kmsKey(b byte) string {
	r.t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{b}, 32))
	require.NoError(r.t, err)
	if r.kms.keys == nil {
		r.kms.keys = map[string]*mldsa.PrivateKey{}
	}
	ref := testARN + hex.EncodeToString([]byte{b})
	r.kms.keys[ref] = key
	return ref
}

func (f *fakeKMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	key, ok := f.keys[*in.KeyId]
	if f.keyErr != nil {
		return nil, f.keyErr
	}
	if !ok {
		return nil, &types.NotFoundException{}
	}
	spki, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	if err != nil {
		return nil, err
	}
	return &kms.GetPublicKeyOutput{KeyId: in.KeyId, KeySpec: types.KeySpecMlDsa65, KeyUsage: types.KeyUsageTypeSignVerify,
		PublicKey: spki, SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecMlDsaShake256}}, nil
}

func (f *fakeKMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	f.signed = append(f.signed, in)
	if f.signErr != nil {
		return nil, f.signErr
	}
	if in.MessageType != types.MessageTypeExternalMu || len(in.Message) != 64 {
		return nil, &types.InvalidKeyUsageException{}
	}
	sig, err := f.keys[*in.KeyId].Sign(nil, in.Message, crypto.MLDSAMu)
	return &kms.SignOutput{Signature: sig}, err
}
