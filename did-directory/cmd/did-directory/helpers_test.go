package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui/signuitest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seeded is the key of a seed of 32 bytes b.
func seeded(t *testing.T, params mldsa.Parameters, b byte) didkey.Signer {
	t.Helper()
	key, err := mldsa.NewPrivateKey(params, bytes.Repeat([]byte{b}, mldsa.PrivateKeySize))
	require.NoError(t, err)
	s, err := didkey.NewMLDSASigner(key)
	require.NoError(t, err)
	return s
}

// rootPins is REGISTRY_ROOT_KEYS with roots pinned from entry 1 on.
func rootPins(t *testing.T, roots ...didkey.Signer) string {
	t.Helper()
	pins := make([]did.RootPin, 0, len(roots))
	for _, r := range roots {
		pins = append(pins, did.RootPin{Key: r.DIDKey(), FromN: 1})
	}
	raw, err := json.Marshal(pins)
	require.NoError(t, err)
	return string(raw)
}

// fakeKMS holds ML-DSA-87 root keys by ARN, and unwraps receipt keys.
type fakeKMS struct {
	fakeDecrypter
	keys    map[string]*mldsa.PrivateKey
	regions []string // of the clients asked for
	signed  int
	signErr error
}

func (f *fakeKMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	key, ok := f.keys[*in.KeyId]
	if !ok {
		return nil, &types.NotFoundException{}
	}
	spki, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	if err != nil {
		return nil, err
	}
	spec := types.KeySpecMlDsa87
	if key.PublicKey().Parameters() == mldsa.MLDSA65() {
		spec = types.KeySpecMlDsa65
	}
	return &kms.GetPublicKeyOutput{KeyId: in.KeyId, KeySpec: spec, KeyUsage: types.KeyUsageTypeSignVerify,
		PublicKey: spki, SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecMlDsaShake256}}, nil
}

func (f *fakeKMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	f.signed++
	if f.signErr != nil {
		return nil, f.signErr
	}
	sig, err := f.keys[*in.KeyId].Sign(nil, in.Message, crypto.MLDSAMu)
	return &kms.SignOutput{Signature: sig}, err
}

// cli runs `did-directory registry` commands the way a person or a Job does, on
// the files of a registry that init made. No run may print a secret of theirs.
type cli struct {
	t        *testing.T
	dir      string
	stdin    string // what a person types
	terminal bool
	now      func() time.Time
	kms      *fakeKMS
	secrets  [][]byte
}

type result struct {
	code           int
	stdout, stderr string
}

// newCLI makes a registry of the network local. The environment names its files
// and no database.
func newCLI(t *testing.T) *cli {
	t.Helper()
	for _, name := range []string{"DATABASE_URL", "UPSTREAM_URL", "REGISTRY_ROOT_KEYS", "RECEIPT_KEY_KMS_CIPHERTEXT"} {
		t.Setenv(name, "")
	}
	c := &cli{t: t, dir: filepath.Join(t.TempDir(), "registry"), now: time.Now, kms: &fakeKMS{}}
	r := c.run("init", "--network", "local", "--dir", c.dir)
	require.Equal(t, 0, r.code, r.stderr)
	for _, name := range []string{"root-1.seed", "root-2.seed", "receipt.seed"} {
		c.secret(c.path(name))
	}
	c.clean(r)
	t.Setenv("REGISTRY_NETWORK", "local")
	t.Setenv("REGISTRY_ROOT_KEYS_FILE", c.path("roots.json"))
	t.Setenv("REGISTRY_ENTRIES_FILE", c.path("entries.json"))
	t.Setenv("RECEIPT_KEY_SEED_FILE", c.path("receipt.seed"))
	return c
}

func (c *cli) path(name string) string { return filepath.Join(c.dir, name) }

// secret notes the seed in the file at path as one that no output may hold.
func (c *cli) secret(path string) {
	c.t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(c.t, err)
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	require.NoError(c.t, err)
	c.secrets = append(c.secrets, seed)
}

func (c *cli) clean(r result) {
	c.t.Helper()
	out := r.stdout + r.stderr
	signuitest.Check(c.t, out)
	for _, seed := range c.secrets {
		for _, form := range []string{hex.EncodeToString(seed), strings.ToUpper(hex.EncodeToString(seed)), string(seed),
			base64.StdEncoding.EncodeToString(seed), base64.RawURLEncoding.EncodeToString(seed), strings.Trim(fmt.Sprintf("%d", seed), "[]")} {
			if strings.Contains(out, form) {
				c.t.Fatal("a command printed a seed")
			}
		}
	}
}

func (c *cli) run(args ...string) result {
	c.t.Helper()
	var out, errOut bytes.Buffer
	tool := &registryTool{stdin: strings.NewReader(c.stdin), terminal: c.terminal, stdout: &out, stderr: &errOut, now: c.now,
		kms: func(_ context.Context, region string) (kmsAPI, error) {
			c.kms.regions = append(c.kms.regions, region)
			return c.kms, nil
		}}
	r := result{tool.run(context.Background(), args), out.String(), errOut.String()}
	c.clean(r)
	return r
}

// ok runs a command that must succeed.
func (c *cli) ok(args ...string) result {
	c.t.Helper()
	r := c.run(args...)
	require.Equal(c.t, 0, r.code, "%s: %s", args[0], r.stderr)
	return r
}

// refused runs a command that must exit with 1, or with the code given, print
// nothing to stdout, and say why.
func (c *cli) refused(says string, args ...string) result {
	c.t.Helper()
	r := c.run(args...)
	assert.Equal(c.t, 1, r.code, "%s: %s", args[0], r.stderr)
	assert.Contains(c.t, signuitest.Squeeze(r.stderr), signuitest.Squeeze(says), "%s: %s", args[0], r.stderr)
	assert.Empty(c.t, r.stdout, "%s", args[0])
	return r
}

// newReceiptKey makes a receipt key in a file and returns its did:key and path.
func (c *cli) newReceiptKey(b byte) (key, path string) {
	c.t.Helper()
	path = filepath.Join(c.t.TempDir(), "next.seed")
	require.NoError(c.t, os.WriteFile(path, []byte(strings.Repeat(hex.EncodeToString([]byte{b}), 32)+"\n"), 0o600))
	c.secret(path)
	return seeded(c.t, mldsa.MLDSA65(), b).DIDKey(), path
}

// signArgs is a sign command with the first root of the registry, confirmed.
func (c *cli) signArgs(args ...string) []string {
	return append([]string{"sign", "--entries", c.path("entries.json"), "--seed-file", c.path("root-1.seed"), "--yes"}, args...)
}

func (c *cli) cosignArgs(signed string, args ...string) []string {
	return append([]string{"sign", "--entries", c.path("entries.json"), "--seed-file", c.path("root-2.seed"), "--yes", "--cosign", signed}, args...)
}

// file writes content to a file of its own and returns the path.
func (c *cli) file(content string) string {
	c.t.Helper()
	path := filepath.Join(c.t.TempDir(), "file.json")
	require.NoError(c.t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func (c *cli) entries() []did.SignedEntry {
	c.t.Helper()
	raw, err := os.ReadFile(c.path("entries.json"))
	require.NoError(c.t, err)
	list, err := did.DecodeSignedEntries(raw)
	require.NoError(c.t, err)
	return list
}

func (c *cli) writeEntries(list []did.SignedEntry) {
	c.t.Helper()
	raw, err := json.Marshal(append([]did.SignedEntry{}, list...))
	require.NoError(c.t, err)
	require.NoError(c.t, os.WriteFile(c.path("entries.json"), raw, 0o600))
}

// list appends what sign printed to the list of entries.
func (c *cli) list(signed string) did.SignedEntry {
	c.t.Helper()
	e := decodeSigned(c.t, signed)
	c.writeEntries(append(c.entries(), e))
	return e
}

func decodeSigned(t *testing.T, signed string) did.SignedEntry {
	t.Helper()
	list, err := did.DecodeSignedEntries([]byte("[" + signed + "]"))
	require.NoError(t, err)
	require.Len(t, list, 1)
	return list[0]
}

// database gives the registry an empty database, and the environment its URL.
func (c *cli) database() string {
	c.t.Helper()
	dsn := storetest.Schema(c.t)
	c.t.Setenv("DATABASE_URL", dsn)
	return dsn
}

// pod opens the database as a pod of the registry does, with the receipt key in
// the file at seed.
func (c *cli) pod(dsn, seed string) *store.PostgresStore {
	c.t.Helper()
	c.t.Setenv("RECEIPT_KEY_SEED_FILE", seed)
	raw, err := os.ReadFile(c.path("roots.json"))
	require.NoError(c.t, err)
	pins, err := did.ParseRootPins(raw)
	require.NoError(c.t, err)
	rawSeed, err := os.ReadFile(seed)
	require.NoError(c.t, err)
	bytesOf, err := hex.DecodeString(strings.TrimSpace(string(rawSeed)))
	require.NoError(c.t, err)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytesOf)
	require.NoError(c.t, err)
	signer, err := didkey.NewMLDSASigner(key)
	require.NoError(c.t, err)
	st, err := store.NewPostgresStore(context.Background(), dsn,
		store.Options{Network: "local", RootPins: pins, ReceiptKey: signer, Required: c.entries()}, zerolog.Nop())
	require.NoError(c.t, err)
	c.t.Cleanup(func() { _ = st.Close() })
	return st
}

// write stores the first operation of the DID named after i, which a classical
// key signed.
func write(st store.Store, i int) (int64, error) {
	d := fmt.Sprintf("did:dimo:%024d", i)
	rec, err := st.AppendAfter(context.Background(), store.AppendRequest{DID: d, CID: fmt.Sprintf("cid-%d", i),
		Op: &did.Operation{Type: did.OpTypeCreate, Alg: didkey.AlgES256, Sig: "AAAA"}, Class: did.SignerClassical})
	if err != nil {
		return 0, err
	}
	return rec.Seq, nil
}

func mustWrite(t *testing.T, st store.Store, i int) int64 {
	t.Helper()
	seq, err := write(st, i)
	require.NoError(t, err)
	return seq
}
