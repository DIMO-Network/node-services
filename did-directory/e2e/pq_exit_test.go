//go:build e2e

// Package e2e runs the programs of this module as those who operate a registry and those who
// use one do: the real binaries, each a process of its own, over HTTP and on Postgres.
//
// It has a build tag, so `go test ./...` leaves it out. scripts/pq-exit.sh runs it with a
// database of its own. With one that is there already:
//
//	DID_DIRECTORY_TEST_DATABASE_URL=postgres://... go test -tags e2e -count=1 -v ./did-directory/e2e
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	network = "e2e"
	// limit is how long all of it may take, the build aside, and patience how long any one
	// thing may take that is waited for.
	limit    = 90 * time.Second
	patience = 20 * time.Second
)

// TestPostQuantumExit is the exit of the milestone that brought the post-quantum rules: once
// a DID is locked to ML-DSA keys, a change to it that is signed with its old classical key is
// refused, by the registry and by a mirror, even one that somebody feeds the change with a
// receipt by the registry's own key. That goes for an update and for a tombstone, and for a
// P-256 key and a secp256k1 one. Then the two ways to end classical signatures for every DID:
// the freeze, and the sunset, which outlives the process.
func TestPostQuantumExit(t *testing.T) {
	w := newWorld(t)

	w.step("a registry with keys of its own, and a mirror that copies it")
	w.directoryTool("registry", "init", "--network", network, "--dir", w.reg)
	w.directoryTool("registry", "apply", "--settings", "/dev/null")
	onlyEntry1 := w.copyOf(w.entries)
	registry := w.start("registry", w.registryEnv(w.entries)...)
	w.directory = registry.url
	mirror := w.mirror("mirror", registry.url)
	w.note("registry %s, mirror %s", registry.url, mirror.url)

	w.step("Alice makes a DID with a P-256 key and Dora one with a secp256k1 key, and somebody steals both keys")
	alice := w.create()
	k256, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	doras := didkey.NewSecp256k1Signer(k256)
	dora := w.createWith(registry, doras)
	stolen := map[string]didkey.Signer{alice: w.stolenKey(alice), dora: doras}

	// What the thief wants is the same all along: each DID with one name more and no key but
	// the stolen one, or gone. Only prev has to follow the log.
	rename := func(head *did.OpLine) *did.Operation {
		op, key := next(head, "at://thief.example"), stolen[head.DID]
		op.RotationKeys, op.PQCommits = []string{key.DIDKey()}, nil
		return optest.Sign(t, key, op)
	}
	remove := func(head *did.OpLine) *did.Operation {
		return optest.Sign(t, stolen[head.DID], &did.Operation{Type: did.OpTypeTombstone, Prev: &head.CID})
	}
	accepted, changed, locked := map[string]*did.Operation{}, map[string]*did.OpLine{}, map[string]*did.OpLine{}
	for _, d := range []string{alice, dora} {
		before := w.head(registry.url, d)
		assert.Equal(t, did.StateClassical, did.StateOf(&before.Operation))
		accepted[d] = rename(before)
		w.takes(registry, d, accepted[d])
		changed[d] = w.head(registry.url, d)
	}
	w.note("not locked, the registry takes the thief's changes: 200")

	w.step("Alice and Dora lock them to ML-DSA-65 keys, with the keys that they still have")
	a1, a2 := w.keygen("alice-1"), w.keygen("alice-2")
	w.dimocli("pq", "lock", alice, "--key-file", a1, "--key-file", a2, "--yes")
	_, d1 := optest.NewPQSigner(t)
	lock := next(changed[dora], "at://dora.example")
	lock.RotationKeys = []string{d1}
	w.takes(registry, dora, optest.Sign(t, doras, lock))
	for _, d := range []string{alice, dora} {
		locked[d] = w.head(registry.url, d)
		require.Equal(t, did.StateLocked, did.StateOf(&locked[d].Operation))
		require.Equal(t, changed[d].CID, *locked[d].Operation.Prev)
	}

	w.step("the thief tries again")
	for _, d := range []string{alice, dora} {
		requireSameButPrev(t, accepted[d], rename(locked[d]))
		w.refuses(registry, d, rename(locked[d]), http.StatusBadRequest, did.ErrClassicalOnLocked)
		w.refuses(registry, d, remove(locked[d]), http.StatusBadRequest, did.ErrClassicalOnLocked)
	}
	end := locked[dora].Seq
	assert.Equal(t, end, w.health(registry.url).Seq, "nothing was stored")
	w.waitForSeq(mirror, end)
	for _, d := range []string{alice, dora} {
		assert.Equal(t, locked[d], w.head(mirror.url, d))
	}
	w.note("the mirror has both DIDs as their owners left them, locked")

	w.step("the thief has the registry's receipt key too, and stands between it and other mirrors")
	receiptKey := w.receiptKey()
	log := w.export(registry.url)
	require.Equal(t, end, log[len(log)-1].Seq(), "Dora's lock is the last record")
	for i, c := range []struct {
		d      string
		theirs func(head *did.OpLine) *did.Operation
	}{{alice, rename}, {alice, remove}, {dora, rename}, {dora, remove}} {
		// The same change on the log as it was before the lock: a mirror takes it. So the line
		// is good in every way, and what stops the next one is the lock.
		inTime, refused := c.theirs(changed[c.d]), c.theirs(locked[c.d])
		requireSameButPrev(t, inTime, refused)
		before := log[:slices.IndexFunc(log, func(l did.Line) bool { return l.Seq() == locked[c.d].Seq })]
		early := w.mirror(fmt.Sprintf("mirror-%d-before-the-lock", i+1), w.hostile(registry, before, c.d, inTime, receiptKey))
		w.waitForSeq(early, before[len(before)-1].Seq()+1)
		assert.Equal(t, *inTime, w.head(early.url, c.d).Operation)
		early.stop(syscall.SIGTERM)
		w.note("%s, vouched for by the registry's key, before the lock: the mirror takes it", kind(inTime))

		w.note("%s, after the lock:", kind(refused))
		late := w.mirrorThatHalts(fmt.Sprintf("mirror-%d-after-the-lock", i+1), w.hostile(registry, log, c.d, refused, receiptKey))
		w.halts(late, locked[c.d], end, did.ErrClassicalOnLocked)
	}
	otherKey, _ := optest.NewPQSigner(t)
	unvouched := w.mirrorThatHalts("mirror-without-a-receipt", w.hostile(registry, log, alice, rename(locked[alice]), otherKey))
	w.halts(unvouched, locked[alice], end, did.ErrReceipt)

	w.step("on call: the registry is frozen")
	bob, carol := w.create(), w.create()
	b1 := w.keygen("bob-1")
	w.dimocli("pq", "commit", bob, "--key-file", b1, "--openings", filepath.Join(w.dir, "bob-openings.json"), "--yes")
	carolsKey := w.stolenKey(carol)
	carols := func(name string) *did.Operation {
		return optest.Sign(t, carolsKey, next(w.head(registry.url, carol), name))
	}
	w.takes(registry, carol, carols("at://carol.example"))
	w.directoryTool("registry", "freeze", "--settings", "/dev/null", "--reason", "somebody forges classical signatures")
	require.Equal(t, true, w.health(registry.url).ClassicalFrozen)
	assert.Contains(t, w.directoryTool("registry", "status", "--settings", "/dev/null"), "somebody forges classical signatures")
	w.refuses(registry, carol, carols("at://frozen.example"), http.StatusServiceUnavailable, did.ErrClassicalFrozen)
	w.signedWithOpSign(registry, alice, a1, "at://alice.example")
	w.note("a change that Alice signs with ML-DSA-65, by dimocli op sign: 200")

	w.step("the sunset, one minute ago")
	sunset := time.Now().Add(-time.Minute).UTC().Format("2006-01-02T15:04:05Z")
	w.addEntry("--kind", did.KindSunset, "--value", sunset)
	w.directoryTool("registry", "apply", "--settings", "/dev/null")
	w.directoryTool("registry", "unfreeze", "--settings", "/dev/null")
	h := w.health(registry.url)
	assert.Equal(t, sunset, h.PQSunset)
	assert.Equal(t, false, h.ClassicalFrozen)
	w.refuses(registry, carol, carols("at://late.example"), http.StatusBadRequest, did.ErrClassicalAfterSunset)
	w.dimocli("pq", "reveal", bob, "--key-file", b1, "--yes")
	assert.Equal(t, did.StateLocked, did.StateOf(&w.head(registry.url, bob).Operation))
	w.note("Bob, who had committed to a key, takes his DID over with it")

	w.step("the registry is killed, and starts again with the list from before the sunset")
	registry.stop(syscall.SIGKILL)
	registry.env = w.registryEnv(onlyEntry1)
	registry.run()
	w.until("the registry is back", registry.ready)
	assert.Equal(t, sunset, w.health(registry.url).PQSunset, "it is in the log, and not in the settings")
	w.refuses(registry, carol, carols("at://later.example"), http.StatusBadRequest, did.ErrClassicalAfterSunset)

	head := w.health(registry.url).Seq
	w.waitForSeq(mirror, head)
	w.until("the mirror knows the sunset", func() error {
		if h := w.health(mirror.url); h.PQSunset != sunset {
			return fmt.Errorf("it says %v", h.PQSunset)
		}
		return nil
	})
	for _, d := range []string{alice, bob, carol, dora} {
		assert.Equal(t, w.head(registry.url, d), w.head(mirror.url, d))
	}
	assert.Equal(t, did.StateLocked, did.StateOf(&w.head(mirror.url, alice).Operation))
	w.note("the mirror holds the same %d records, and the same sunset, %s", len(w.export(mirror.url)), sunset)
}

// next is an update of the DID whose latest record is head, which gives it a name and leaves
// the rest as it is.
func next(head *did.OpLine, name string) *did.Operation {
	op := head.Operation
	return &did.Operation{Type: did.OpTypeCreate, RotationKeys: op.RotationKeys, VerificationMethods: op.VerificationMethods, AlsoKnownAs: []string{name},
		Services: op.Services, PQCommits: op.PQCommits, Prev: &head.CID}
}

// kind says what op is and what signed it, for whoever reads along.
func kind(op *did.Operation) string {
	what := "an update"
	if op.IsTombstone() {
		what = "a tombstone"
	}
	return what + " signed with " + op.Alg
}

// requireSameButPrev fails if the two operations differ in more than the one they follow, and
// so in the signature.
func requireSameButPrev(t *testing.T, a, b *did.Operation) {
	t.Helper()
	x, y := *a, *b
	x.Prev, x.Sig, y.Prev, y.Sig = nil, "", nil, ""
	require.Equal(t, x, y)
}

// world is one run: a folder with everything that it makes, and the programs.
type world struct {
	t   *testing.T
	ctx context.Context

	dir      string
	home     string // dimocli's, with its keystore
	bin      string
	reg      string // the registry's keys, pins and entries
	entries  string
	database string
	steps    int

	directory string // the registry's address, for dimocli
}

func newWorld(t *testing.T) *world {
	t.Helper()
	database := storetest.Schema(t) // It is dropped last, when no process uses it any more.
	dir := t.TempDir()
	w := &world{t: t, dir: dir, home: filepath.Join(dir, "home"), bin: filepath.Join(dir, "bin"),
		reg: filepath.Join(dir, "registry"), entries: filepath.Join(dir, "registry", "entries.json"), database: database}
	require.NoError(t, os.Mkdir(w.home, 0o700))

	// Whoever ends the test ends it by its context, and what it has started ends with it.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	t.Cleanup(stop)
	w.ctx = ctx
	w.step("the programs, as they are in this checkout")
	build := exec.CommandContext(ctx, "go", "build", "-o", w.bin+string(filepath.Separator), "../cmd/did-directory", "../cmd/dimocli")
	out, err := build.CombinedOutput()
	require.NoError(t, err, string(out))
	timed, cancel := context.WithTimeout(ctx, limit)
	t.Cleanup(cancel)
	w.ctx = timed
	return w
}

// step begins a part of the run, for whoever reads along, and note says what came of it.
func (w *world) step(what string) {
	w.t.Helper()
	w.steps++
	w.t.Logf("%d. %s", w.steps, what)
}

func (w *world) note(format string, args ...any) {
	w.t.Helper()
	w.t.Logf("     "+format, args...)
}

// until waits for something that another process does.
func (w *world) until(what string, done func() error) {
	w.t.Helper()
	deadline := time.Now().Add(patience)
	for {
		err := done()
		if err == nil {
			return
		}
		if w.ctx.Err() != nil || time.Now().After(deadline) {
			w.t.Fatalf("waiting until %s: %v (%v)", what, err, w.ctx.Err())
		}
		select {
		case <-w.ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// env is all that a program gets: nothing of whoever runs the test comes through.
func (w *world) env(more ...string) []string {
	return append([]string{"HOME=" + w.home, "PATH=" + os.Getenv("PATH")}, more...)
}

func (w *world) registryEnv(entries string) []string {
	return []string{"DATABASE_URL=" + w.database, "REGISTRY_NETWORK=" + network, "REGISTRY_ROOT_KEYS_FILE=" + filepath.Join(w.reg, "roots.json"),
		"REGISTRY_ENTRIES_FILE=" + entries, "RECEIPT_KEY_SEED_FILE=" + filepath.Join(w.reg, "receipt.seed")}
}

// tool runs a program that ends by itself, and returns what it writes to stdout.
func (w *world) tool(name string, env []string, args ...string) string {
	w.t.Helper()
	cmd := exec.CommandContext(w.ctx, filepath.Join(w.bin, name), args...)
	cmd.Env = w.env(env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(w.t, cmd.Run(), "%s %s\n%s%s", name, strings.Join(args, " "), &stdout, &stderr)
	return stdout.String()
}

func (w *world) directoryTool(args ...string) string {
	w.t.Helper()
	return w.tool("did-directory", w.registryEnv(w.entries), args...)
}

// dimocli runs a command of a person, against the registry.
func (w *world) dimocli(args ...string) string {
	w.t.Helper()
	return w.tool("dimocli", []string{"DIRECTORY_URL=" + w.directory}, args...)
}

// create makes the DID of a person, whose P-256 key goes to dimocli's keystore.
func (w *world) create() string {
	w.t.Helper()
	_, rest, ok := strings.Cut(w.dimocli("create"), "DID created: ")
	require.True(w.t, ok)
	d, _, _ := strings.Cut(rest, "\n")
	require.True(w.t, did.CanExist(d), d)
	return d
}

// createWith makes the DID of a person whose key dimocli did not make.
func (w *world) createWith(registry *node, key didkey.Signer) string {
	w.t.Helper()
	op := optest.Sign(w.t, key, &did.Operation{Type: did.OpTypeCreate, Network: network, RotationKeys: []string{key.DIDKey()},
		VerificationMethods: map[string]string{"signing": key.DIDKey()}, Services: map[string]did.Service{}})
	d, err := did.DeriveFromGenesis(op)
	require.NoError(w.t, err)
	w.takes(registry, d, op)
	return d
}

// stolenKey is the key of d, as anybody has it who has copied the file.
func (w *world) stolenKey(d string) didkey.Signer {
	w.t.Helper()
	raw, err := os.ReadFile(filepath.Join(w.home, ".dimo", "keys", strings.TrimPrefix(d, "did:dimo:")+".json"))
	require.NoError(w.t, err)
	var entry struct {
		PrivateKey []byte `json:"privateKeyBase64"`
	}
	require.NoError(w.t, json.Unmarshal(raw, &entry))
	key, err := x509.ParsePKCS8PrivateKey(entry.PrivateKey)
	require.NoError(w.t, err)
	ec, ok := key.(*ecdsa.PrivateKey)
	require.True(w.t, ok)
	s, err := didkey.NewECDSASigner(ec)
	require.NoError(w.t, err)
	return s
}

func (w *world) keygen(name string) (path string) {
	w.t.Helper()
	path = filepath.Join(w.dir, name+".json")
	w.dimocli("pq", "keygen", "--out", path)
	return path
}

// signedWithOpSign has d take a new name, by an operation that dimocli op sign signs with the
// key in a file.
func (w *world) signedWithOpSign(registry *node, d, key, name string) {
	w.t.Helper()
	unsigned, err := json.Marshal(next(w.head(registry.url, d), name).ToUnsigned())
	require.NoError(w.t, err)
	path, out := filepath.Join(w.dir, "op.json"), filepath.Join(w.dir, "signed.json")
	require.NoError(w.t, os.WriteFile(path, unsigned, 0o600))
	w.dimocli("op", "sign", "--did", d, "--key-file", key, "--out", out, "--yes", path)
	raw, err := os.ReadFile(out)
	require.NoError(w.t, err)
	signed, err := did.DecodeOperation(raw)
	require.NoError(w.t, err)
	w.takes(registry, d, signed)
}

// addEntry signs the next entry with a root key and appends it to the registry's list.
func (w *world) addEntry(flags ...string) {
	w.t.Helper()
	signed := w.directoryTool(append([]string{"registry", "sign", "--settings", "/dev/null", "--entries", w.entries,
		"--seed-file", filepath.Join(w.reg, "root-1.seed"), "--yes"}, flags...)...)
	raw, err := os.ReadFile(w.entries)
	require.NoError(w.t, err)
	var list []json.RawMessage
	require.NoError(w.t, json.Unmarshal(raw, &list))
	raw, err = json.Marshal(append(list, json.RawMessage(signed)))
	require.NoError(w.t, err)
	require.NoError(w.t, os.WriteFile(w.entries, raw, 0o600))
}

func (w *world) copyOf(path string) string {
	w.t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(w.t, err)
	require.NoError(w.t, os.WriteFile(path+".copy", raw, 0o600))
	return path + ".copy"
}

func (w *world) receiptKey() didkey.Signer {
	w.t.Helper()
	seed, err := config.ReadSeed(filepath.Join(w.reg, "receipt.seed"))
	require.NoError(w.t, err)
	key, err := config.ReceiptKeyFromSeed(seed)
	require.NoError(w.t, err)
	return key
}

// node is a did-directory that serves, as a process of its own.
type node struct {
	w    *world
	name string
	url  string
	env  []string
	port int
	log  string // the file that it writes to

	cmd  *exec.Cmd
	done chan struct{} // closed when the process has ended
}

// start starts a node, and waits until it serves.
func (w *world) start(name string, env ...string) *node {
	w.t.Helper()
	// The server listens on every address, so the port has to be free on all of them.
	l, err := net.Listen("tcp", ":0")
	require.NoError(w.t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(w.t, l.Close())
	n := &node{w: w, name: name, port: port, url: fmt.Sprintf("http://127.0.0.1:%d", port), env: env, log: filepath.Join(w.dir, name+".log")}
	w.t.Cleanup(func() {
		n.stop(syscall.SIGTERM)
		if w.t.Failed() {
			n.showLog()
		}
	})
	n.run()
	w.until(name+" serves", func() error {
		if h := w.health(n.url); h.Mirror != nil && h.Mirror.Halted != nil {
			return nil // It serves nothing, which is for the test to look at.
		}
		return n.ready()
	})
	return n
}

// run starts the process, and leaves it running.
func (n *node) run() {
	n.w.t.Helper()
	out, err := os.OpenFile(n.log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	require.NoError(n.w.t, err)
	defer func() { _ = out.Close() }()
	cmd := exec.Command(filepath.Join(n.w.bin, "did-directory"), "-settings", "/dev/null")
	cmd.Env = n.w.env(append([]string{"PORT=" + strconv.Itoa(n.port), "MIRROR_POLL_INTERVAL=100ms"}, n.env...)...)
	cmd.Stdout, cmd.Stderr = out, out
	require.NoError(n.w.t, cmd.Start())
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	n.cmd, n.done = cmd, done
}

// stop ends the process and waits until it is gone. One that has ended is left alone: its PID
// may be another's by now.
func (n *node) stop(sig os.Signal) {
	if n.cmd == nil {
		return
	}
	select {
	case <-n.done:
		return
	default:
	}
	_ = n.cmd.Process.Signal(sig)
	select {
	case <-n.done:
	case <-time.After(5 * time.Second):
		_ = n.cmd.Process.Kill()
		<-n.done
	}
}

// ready fails until the node's readiness check passes, and for good if the process has ended.
func (n *node) ready() error {
	n.w.t.Helper()
	select {
	case <-n.done:
		n.w.t.Fatalf("%s has ended: %v", n.name, n.cmd.ProcessState)
	default:
	}
	var body map[string]any
	status, err := n.w.get(n.url+"/ready", &body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("%d: %v", status, body["error"])
	}
	return nil
}

func (n *node) showLog() {
	raw, err := os.ReadFile(n.log)
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	n.w.t.Logf("the end of the log of %s:\n%s", n.name, strings.Join(lines[max(0, len(lines)-15):], "\n"))
}

// mirror starts a mirror of upstream with a database of its own.
func (w *world) mirror(name, upstream string) *node {
	w.t.Helper()
	return w.start(name, "UPSTREAM_URL="+upstream, "DATABASE_URL="+storetest.Schema(w.t), "REGISTRY_NETWORK="+network,
		"REGISTRY_ROOT_KEYS_FILE="+filepath.Join(w.reg, "roots.json"))
}

// mirrorThatHalts is mirror for one whose upstream is no good, and which must notice.
func (w *world) mirrorThatHalts(name, upstream string) *node {
	w.t.Helper()
	n := w.mirror(name, upstream)
	w.until(name+" halts", func() error {
		if h := w.health(n.url); h.Mirror == nil || h.Mirror.Halted == nil {
			return errors.New("it has not halted")
		}
		return nil
	})
	return n
}

// halts checks that a mirror has stopped at the record after seq, a change of the DID whose
// latest record is head, for the reason want, and that nothing of that record shows.
func (w *world) halts(n *node, head *did.OpLine, seq int64, want error) {
	w.t.Helper()
	m := w.health(n.url).Mirror
	assert.Equal(w.t, seq+1, m.Halted.Seq)
	assert.Equal(w.t, head.DID, m.Halted.DID)
	require.Contains(w.t, m.Halted.Reason, want.Error())
	for _, other := range []error{did.ErrClassicalOnLocked, did.ErrReceipt, did.ErrBadSignature, did.ErrCreatedAtOrder} {
		if !errors.Is(want, other) {
			assert.NotContains(w.t, m.Halted.Reason, other.Error(), "one reason, and no other")
		}
	}
	assert.Equal(w.t, seq, m.Seq, "it applied nothing more")
	require.ErrorContains(w.t, n.ready(), want.Error())
	// What it had applied it serves for a few seconds more.
	var data struct {
		CID string `json:"cid"`
	}
	status, err := w.get(n.url+"/"+head.DID+"/data", &data)
	require.NoError(w.t, err)
	if status != http.StatusServiceUnavailable {
		require.Equal(w.t, http.StatusOK, status)
		assert.Equal(w.t, head.CID, data.CID)
	}
	w.note("the mirror halts at seq %d: %s", m.Halted.Seq, m.Halted.Reason)
	n.stop(syscall.SIGTERM)
}

// hostile is the address of whoever stands between a mirror and the registry. They pass on the
// lines of log and then add one of their own: op, a change of d, with a receipt by key.
func (w *world) hostile(registry *node, log []did.Line, d string, op *did.Operation, key didkey.Signer) string {
	w.t.Helper()
	last := log[len(log)-1]
	at, err := did.ParseCreatedAt(last.CreatedAt())
	require.NoError(w.t, err)
	require.Nil(w.t, last.Op.PQSunset, "no sunset is set yet")
	line := did.OpLine{Seq: last.Seq() + 1, DID: d, Operation: *op, CreatedAt: did.FormatCreatedAt(at.Add(time.Millisecond))}
	line.CID, err = did.ComputeCID(op)
	require.NoError(w.t, err)
	msg, err := did.OperationReceiptMessage(line.Seq, line.DID, line.CID, op.Sig, line.CreatedAt, nil)
	require.NoError(w.t, err)
	line.Receipt, err = key.SignDomain(w.ctx, didkey.DomainReceipt, msg)
	require.NoError(w.t, err)
	added, err := json.Marshal(line)
	require.NoError(w.t, err)

	upstream, err := url.Parse(registry.url)
	require.NoError(w.t, err)
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/export" {
			proxy.ServeHTTP(rw, r)
			return
		}
		after, err := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, registry.url+r.URL.RequestURI(), nil)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusInternalServerError)
			return
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		rw.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		rw.Header().Set(handlers.SeqHeader, strconv.FormatInt(line.Seq, 10))
		lines := bufio.NewReader(resp.Body)
		for {
			raw, err := lines.ReadBytes('\n')
			if err != nil {
				break
			}
			var rec struct {
				Seq int64 `json:"seq"`
			}
			if json.Unmarshal(raw, &rec) == nil && rec.Seq <= last.Seq() {
				_, _ = rw.Write(raw)
			}
		}
		if after < line.Seq {
			_, _ = rw.Write(append(added, '\n'))
		}
	}))
	w.t.Cleanup(srv.Close)
	return srv.URL
}

// health is what GET /health of a node says.
type health struct {
	Seq             int64 `json:"seq"`
	PQSunset        any   `json:"pqSunset"`
	ClassicalFrozen any   `json:"classicalFrozen"`
	Mirror          *struct {
		Seq    int64       `json:"seq"`
		Halted *mirrorHalt `json:"halted"`
	} `json:"mirror"`
}

type mirrorHalt struct {
	Seq    int64  `json:"seq"`
	DID    string `json:"did"`
	Reason string `json:"reason"`
}

// health is empty while the node does not answer.
func (w *world) health(base string) *health {
	var h health
	if status, err := w.get(base+"/health", &h); err != nil || status != http.StatusOK {
		return &health{}
	}
	return &h
}

func (w *world) waitForSeq(mirror *node, seq int64) {
	w.t.Helper()
	w.until(fmt.Sprintf("%s has seq %d", mirror.name, seq), func() error {
		m := w.health(mirror.url).Mirror
		switch {
		case m == nil:
			return errors.New("it does not answer")
		case m.Halted != nil:
			w.t.Fatalf("%s has halted: %+v", mirror.name, *m.Halted)
		case m.Seq < seq:
			return fmt.Errorf("it has seq %d", m.Seq)
		}
		return mirror.ready()
	})
}

// head is the last line of d's log at a directory, which has to be a whole one.
func (w *world) head(base, d string) *did.OpLine {
	w.t.Helper()
	var raw json.RawMessage
	status, err := w.get(base+"/"+d+"/log/audit", &raw)
	require.NoError(w.t, err)
	require.Equal(w.t, http.StatusOK, status, string(raw))
	lines, err := did.DecodeOpLines(raw)
	require.NoError(w.t, err)
	require.NotEmpty(w.t, lines)
	return &lines[len(lines)-1]
}

// export is the whole log of a directory.
func (w *world) export(base string) []did.Line {
	w.t.Helper()
	req, err := http.NewRequestWithContext(w.ctx, http.MethodGet, base+"/export?after=0&limit=100", nil)
	require.NoError(w.t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(w.t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(w.t, http.StatusOK, resp.StatusCode)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(w.t, err)
	var log []did.Line
	for text := range bytes.Lines(raw) {
		line, err := did.DecodeLine(text)
		require.NoError(w.t, err)
		log = append(log, line)
	}
	require.Less(w.t, len(log), 100, "one page has all of it")
	return log
}

func (w *world) get(address string, into any) (status int, err error) {
	req, err := http.NewRequestWithContext(w.ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, err
	}
	return do(req, into)
}

// post submits op, and returns the status.
func (w *world) post(base, d string, op *did.Operation, into any) int {
	w.t.Helper()
	raw, err := json.Marshal(op)
	require.NoError(w.t, err)
	req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, base+"/"+d, bytes.NewReader(raw))
	require.NoError(w.t, err)
	req.Header.Set("Content-Type", "application/json")
	status, err := do(req, into)
	require.NoError(w.t, err)
	return status
}

func do(req *http.Request, into any) (status int, err error) {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil || into == nil {
		return resp.StatusCode, err
	}
	return resp.StatusCode, json.Unmarshal(raw, into)
}

// takes checks that the registry stores op.
func (w *world) takes(registry *node, d string, op *did.Operation) {
	w.t.Helper()
	var body map[string]any
	require.Equal(w.t, http.StatusOK, w.post(registry.url, d, op, &body), "%v", &body)
}

// refuses checks that the registry refuses op with a status and a reason, and stores nothing.
func (w *world) refuses(registry *node, d string, op *did.Operation, status int, want error) {
	w.t.Helper()
	before := w.health(registry.url).Seq
	require.NotZero(w.t, before)
	var body struct {
		Error string `json:"error"`
	}
	require.Equal(w.t, status, w.post(registry.url, d, op, &body), "%v", &body)
	require.Contains(w.t, body.Error, want.Error())
	assert.Equal(w.t, before, w.health(registry.url).Seq, "nothing was stored")
	w.note("%s: %d, %s", kind(op), status, body.Error)
}
