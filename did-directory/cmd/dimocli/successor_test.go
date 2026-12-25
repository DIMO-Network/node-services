package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
)

// flaky is a directory in front of the world's. onPost, when set, gets each operation and
// what lets the directory take it, and its answer is lost.
type flaky struct {
	*relayWorld
	c      *client.Client
	onPost atomic.Pointer[func(take func())]
	down   atomic.Bool // it can't be asked
	old    atomic.Bool // it answers with the car's first operation only
}

func newFlaky(t *testing.T) *flaky {
	w := &flaky{relayWorld: newRelayWorld(t)}
	to, err := url.Parse(w.f.Directory.BaseURL())
	require.NoError(t, err)
	proxy := httputil.NewSingleHostReverseProxy(to)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if on := w.onPost.Load(); r.Method == http.MethodPost && on != nil {
			(*on)(func() { proxy.ServeHTTP(httptest.NewRecorder(), r) })
			panic(http.ErrAbortHandler)
		}
		if w.down.Load() {
			panic(http.ErrAbortHandler)
		}
		if w.old.Load() {
			rec := httptest.NewRecorder()
			proxy.ServeHTTP(rec, r)
			var entries []json.RawMessage
			if assert.NoError(t, json.Unmarshal(rec.Body.Bytes(), &entries)) {
				assert.NoError(t, json.NewEncoder(rw).Encode(entries[:1]))
			}
			return
		}
		proxy.ServeHTTP(rw, r)
	}))
	t.Cleanup(srv.Close)
	w.c = client.New(srv.URL)
	return w
}

func (w *flaky) on(post func(take func())) { w.onPost.Store(&post) }

// next are the files of car that wait for the directory's word.
func next(t *testing.T, car string) []string {
	t.Helper()
	out, err := filepath.Glob(strings.TrimSuffix(keyFilePath(car), ".json") + ".next-*.json")
	require.NoError(t, err)
	return out
}

// revocation is what revoke-since signs for car, with what it puts in force.
func (w *flaky) revocation(car string) (*did.Operation, successor) {
	w.t.Helper()
	prev, current, err := getLatestCIDAndOp(w.t.Context(), w.f.Directory, car)
	require.NoError(w.t, err)
	old, err := readSigner(keyFilePath(car))
	require.NoError(w.t, err)
	era := w.stateOf(car).Current()
	key, err := newFileSignerNew()
	require.NoError(w.t, err)
	opening, commitment, err := newCommitment(w.f.Controller, era.Number+1, false)
	require.NoError(w.t, err)
	at := effectiveAfter(era.Start, time.Now())
	since, err := time.Parse(time.RFC3339, at)
	require.NoError(w.t, err)
	op, err := signOpWith(w.t.Context(), old, buildRevokeSince(current, prev, key.DIDKey(), commitment, since.Add(-time.Second).Format(time.RFC3339), at))
	require.NoError(w.t, err)
	return op, successor{Signer: key, Opening: &opening}
}

// inPlace asserts that car's files are s's, the only ones, and that the directory agrees.
func (w *flaky) inPlace(car string, s successor) {
	w.t.Helper()
	have, err := readSigner(keyFilePath(car))
	require.NoError(w.t, err)
	assert.Equal(w.t, s.Signer.DIDKey(), have.DIDKey())
	assert.Equal(w.t, []string{have.DIDKey()}, headOf(w.t, w.dir, car).RotationKeys)
	opening, err := LoadOpening(car)
	require.NoError(w.t, err)
	assert.NoError(w.t, control.Verify(w.stateOf(car).Current().Commitment, *opening))
	assert.Empty(w.t, next(w.t, car))
	info, err := os.Stat(keyFilePath(car))
	require.NoError(w.t, err)
	assert.Equal(w.t, os.FileMode(0o600), info.Mode().Perm())
}

func contents(t *testing.T, paths ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		require.NoError(t, err)
		out[p] = string(b)
	}
	return out
}

// A run can end after every step. The next command for the car finds the key that counts.
func TestSuccessor_ARunThatEnded(t *testing.T) {
	for name, c := range map[string]struct {
		run   func(w *flaky, car string, op *did.Operation, s successor)
		taken bool
	}{
		"before it sent": {func(w *flaky, car string, op *did.Operation, s successor) {
			_, err := s.store(car, op)
			require.NoError(w.t, err)
		}, false},
		"after the answer": {func(w *flaky, car string, op *did.Operation, s successor) {
			_, err := s.store(car, op)
			require.NoError(w.t, err)
			_, err = w.c.Submit(w.t.Context(), car, op)
			require.NoError(w.t, err)
		}, true},
		"between the opening and the key": {func(w *flaky, car string, op *did.Operation, s successor) {
			f, err := s.store(car, op)
			require.NoError(w.t, err)
			_, err = w.c.Submit(w.t.Context(), car, op)
			require.NoError(w.t, err)
			require.NoError(w.t, f.placeOpening(car, true))
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newFlaky(t)
			car := w.car()
			before := contents(t, keyFilePath(car), openingFilePath(car))
			op, s := w.revocation(car)
			c.run(w, car, op, s)
			require.Len(t, next(t, car), 1)

			// Without the directory nobody knows, and nothing is touched.
			all, err := filepath.Glob(filepath.Join(keystoreDir(), "*"))
			require.NoError(t, err)
			was := contents(t, all...)
			w.down.Store(true)
			_, err = loadSigner(t.Context(), w.c, car)
			require.ErrorContains(t, err, next(t, car)[0])
			assert.ErrorContains(t, err, keyFilePath(car))
			assert.Equal(t, was, contents(t, all...))
			w.down.Store(false)

			got, err := loadSigner(t.Context(), w.c, car)
			require.NoError(t, err)
			if c.taken {
				assert.Equal(t, s.Signer.DIDKey(), got.DIDKey())
				w.inPlace(car, s)
				old, err := filepath.Glob(strings.TrimSuffix(keyFilePath(car), ".json") + ".before-*.json")
				require.NoError(t, err)
				require.Len(t, old, 1)
				assert.Equal(t, before[keyFilePath(car)], contents(t, old...)[old[0]], "no key is ever deleted")
				assert.Equal(t, before[openingFilePath(car)], contents(t, earlierOpeningPath(car, 0))[earlierOpeningPath(car, 0)], "it still proves the era before")
				return
			}
			// The operation could be on its way still, so its key stays.
			assert.Equal(t, before, contents(t, keyFilePath(car), openingFilePath(car)))
			require.Len(t, next(t, car), 1)
			// Another one goes through with the old key. Then the first can't any more.
			op, s = w.revocation(car)
			unsent := contents(t, next(t, car)...)
			_, err = submitSuccessor(t.Context(), w.c, car, op, s)
			require.NoError(t, err)
			w.inPlace(car, s)
			for path, key := range unsent {
				path = strings.Replace(path, ".next-", ".unused-", 1)
				assert.Equal(t, key, contents(t, path)[path], "no key is ever deleted")
			}
		})
	}
}

// What a run left is found whatever the home folder is called.
func TestSuccessor_AHomeWithBrackets(t *testing.T) {
	w := newFlaky(t)
	home := filepath.Join(t.TempDir(), "me [work]")
	require.NoError(t, os.Mkdir(home, 0o700))
	t.Setenv("HOME", home)
	car := w.car()
	op, s := w.revocation(car)
	_, err := s.store(car, op)
	require.NoError(t, err)
	_, err = w.c.Submit(t.Context(), car, op)
	require.NoError(t, err)
	got, err := loadSigner(t.Context(), w.c, car)
	require.NoError(t, err)
	assert.Equal(t, s.Signer.DIDKey(), got.DIDKey())
}

// An answer from before the operation that the new key follows says nothing about it.
func TestSuccessor_AnOldAnswer(t *testing.T) {
	w := newFlaky(t)
	car := w.car()
	op, s := w.revocation(car)
	_, err := submitSuccessor(t.Context(), w.c, car, op, s)
	require.NoError(t, err)
	op, s = w.revocation(car)
	_, err = s.store(car, op)
	require.NoError(t, err)
	_, err = w.c.Submit(t.Context(), car, op)
	require.NoError(t, err)
	paths := append(next(t, car), keyFilePath(car), openingFilePath(car))
	was := contents(t, paths...)

	w.old.Store(true)
	_, err = loadSigner(t.Context(), w.c, car)
	require.ErrorContains(t, err, "an old one, or another directory's")
	assert.Equal(t, was, contents(t, paths...))

	w.old.Store(false)
	_, err = loadSigner(t.Context(), w.c, car)
	require.NoError(t, err)
	w.inPlace(car, s)
}

// The answer is lost: the command itself finds out what became of the operation.
func TestSuccessor_TheAnswerIsLost(t *testing.T) {
	w := newFlaky(t)
	car := w.car()
	op, s := w.revocation(car)
	w.on(func(take func()) { take() })
	resp, err := submitSuccessor(t.Context(), w.c, car, op, s)
	require.NoError(t, err, "taken")
	assert.Equal(t, car, resp.DID)
	w.inPlace(car, s)

	op2, s2 := w.revocation(car)
	w.on(func(func()) {})
	_, err = submitSuccessor(t.Context(), w.c, car, op2, s2)
	require.ErrorContains(t, err, "the old key counts")
	require.Len(t, next(t, car), 1)
	got, err := loadSigner(t.Context(), w.c, car)
	require.NoError(t, err)
	assert.Equal(t, s.Signer.DIDKey(), got.DIDKey())

	// It arrives after all.
	w.onPost.Store(nil)
	_, err = w.c.Submit(t.Context(), car, op2)
	require.NoError(t, err)
	_, err = loadSigner(t.Context(), w.c, car)
	require.NoError(t, err)
	w.inPlace(car, s2)

	// Taken, and the directory is away right after.
	op, s = w.revocation(car)
	w.on(func(take func()) { take(); w.down.Store(true) })
	_, err = submitSuccessor(t.Context(), w.c, car, op, s)
	require.ErrorContains(t, err, "isn't known")
	require.ErrorContains(t, err, next(t, car)[0])
	w.down.Store(false)
	w.onPost.Store(nil)
	// The next command is one for many vehicles.
	out, err := w.delete(control.DeleteModeHard, yes, car, w.car())
	require.NoError(t, err, out)
	assert.Empty(t, next(t, car))
}

// Nothing is sent when the new key can't be stored.
func TestSuccessor_NoRoom(t *testing.T) {
	w := newFlaky(t)
	car := w.car()
	w.on(func(func()) { t.Error("sent") })
	op, s := w.revocation(car)
	require.NoError(t, os.Chmod(keystoreDir(), 0o500))
	t.Cleanup(func() { _ = os.Chmod(keystoreDir(), 0o700) })
	if f, err := os.CreateTemp(keystoreDir(), "x"); err == nil { // as root, who may always write
		_ = f.Close()
		t.Skip("this user writes everywhere")
	}
	_, err := submitSuccessor(t.Context(), w.c, car, op, s)
	assert.ErrorContains(t, err, "nothing was sent")
	got, err := loadSigner(t.Context(), w.c, car)
	require.NoError(t, err)
	assert.Equal(t, headOf(t, w.dir, car).RotationKeys, []string{got.DIDKey()})
}

// Runs at once for one car: one operation is taken, and its key is the one that is left.
func TestSuccessor_RunsAtOnce(t *testing.T) {
	w := newFlaky(t)
	for range 10 {
		car := w.car()
		const runs = 6
		var ops [runs]*did.Operation
		var ss [runs]successor
		for i := range runs {
			ops[i], ss[i] = w.revocation(car)
		}
		var wg sync.WaitGroup
		won := make([]bool, runs)
		for i := range runs {
			wg.Go(func() {
				_, err := submitSuccessor(context.Background(), w.c, car, ops[i], ss[i])
				won[i] = err == nil
				_, err = loadSigner(context.Background(), w.c, car)
				assert.NoError(t, err)
			})
		}
		wg.Wait()
		_, err := loadSigner(t.Context(), w.c, car)
		require.NoError(t, err)
		n := 0
		for i := range runs {
			if won[i] {
				n++
				w.inPlace(car, ss[i])
			}
		}
		assert.Equal(t, 1, n)
	}
}

// A run that was asleep since its answer doesn't put its opening over a later one.
func TestSuccessor_ALateRun(t *testing.T) {
	w := newFlaky(t)
	car := w.car()
	op, s := w.revocation(car)
	late, err := s.store(car, op)
	require.NoError(t, err)
	_, err = w.c.Submit(t.Context(), car, op)
	require.NoError(t, err)
	_, err = loadSigner(t.Context(), w.c, car)
	require.NoError(t, err)
	op, s = w.revocation(car)
	_, err = submitSuccessor(t.Context(), w.c, car, op, s)
	require.NoError(t, err)
	require.NoError(t, late.takePlace(car, true, true))
	w.inPlace(car, s)
}

// Two runs that read the same waiting file: the second finds the new key in the old one's
// place, and the old one stays where the first put it.
func TestSuccessor_TwoRunsKeepTheOldKey(t *testing.T) {
	w := newFlaky(t)
	car := w.car()
	before := contents(t, keyFilePath(car))[keyFilePath(car)]
	op, s := w.revocation(car)
	first, err := s.store(car, op)
	require.NoError(t, err)
	second := *first
	_, err = w.c.Submit(t.Context(), car, op)
	require.NoError(t, err)
	require.NoError(t, first.takePlace(car, true, true))
	require.NoError(t, second.takePlace(car, true, true))
	w.inPlace(car, s)
	old := first.aside(".before-")
	assert.Equal(t, before, contents(t, old)[old], "no key is ever deleted")
	info, err := os.Stat(old)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// A disk without second names for a file, as exFAT is: the old key is kept as a copy, and
// two runs keep it as well.
func TestSuccessor_KeepsTheOldKeyWithoutLinks(t *testing.T) {
	linkFile = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.ENOTSUP} }
	t.Cleanup(func() { linkFile = os.Link })
	w := newFlaky(t)
	car := w.car()
	before := contents(t, keyFilePath(car))[keyFilePath(car)]
	op, s := w.revocation(car)
	first, err := s.store(car, op)
	require.NoError(t, err)
	second := *first
	_, err = w.c.Submit(t.Context(), car, op)
	require.NoError(t, err)
	require.NoError(t, first.takePlace(car, true, true))
	require.NoError(t, second.takePlace(car, true, true))
	w.inPlace(car, s)
	old := first.aside(".before-")
	assert.Equal(t, before, contents(t, old)[old], "no key is ever deleted")
	info, err := os.Stat(old)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// The program itself, stopped with SIGKILL while the directory has the operation, and
// started again: rotate, revoke-since and transfer.
func TestSuccessor_Killed(t *testing.T) {
	for _, cmd := range []string{"rotate", "revoke-since", "transfer"} {
		for _, taken := range []bool{true, false} {
			t.Run(cmd+map[bool]string{true: ", taken", false: ", not taken"}[taken], func(t *testing.T) {
				w := newFlaky(t)
				car, buyer := w.car(), w.car()
				args := []string{cmd, "-server", w.c.BaseURL(), "-did", car}
				switch cmd {
				case "revoke-since":
					args = append(args, "-since", time.Now().Add(-time.Minute).UTC().Format(time.RFC3339))
				case "transfer":
					args = append(args, "-to", buyer)
				}
				run := func(args ...string) *exec.Cmd {
					p := exec.Command(os.Args[0], "-test.run=^TestDimocliMain$")
					p.Env = append(os.Environ(), "DIMOCLI_TEST_ARGS="+strings.Join(args, "\x1f"), "DIRECTORY_URL="+w.c.BaseURL())
					return p
				}
				before := headOf(t, w.dir, car).RotationKeys
				p := run(args...)
				arrived, killed := make(chan bool), make(chan bool)
				w.on(func(take func()) {
					if taken {
						take()
					}
					close(arrived)
					<-killed
				})
				var out bytes.Buffer
				p.Stdout, p.Stderr = &out, &out
				require.NoError(t, p.Start())
				select {
				case <-arrived:
				case <-time.After(time.Minute):
				}
				require.NoError(t, p.Process.Signal(syscall.SIGKILL))
				require.Error(t, p.Wait())
				close(killed)
				require.False(t, p.ProcessState.Exited(), "killed: %s", out.String())
				require.Len(t, next(t, car), 1)
				w.onPost.Store(nil)

				keys, err := run("pubkey", car).Output()
				require.NoError(t, err)
				now := headOf(t, w.dir, car).RotationKeys
				assert.Equal(t, now[0], strings.TrimSpace(string(keys)))
				assert.Equal(t, !taken, now[0] == before[0])
				opening, err := LoadOpening(car)
				require.NoError(t, err)
				assert.NoError(t, control.Verify(w.stateOf(car).Current().Commitment, *opening))

				// And another command goes through, with the key that counts.
				if cmd == "revoke-since" && taken { // the era it is for has just begun
					args = []string{"rotate", "-did", car}
				}
				if said, err := run(args...).CombinedOutput(); assert.NoError(t, err, string(said)) {
					assert.Empty(t, next(t, car))
					have, err := readSigner(keyFilePath(car))
					require.NoError(t, err)
					assert.Equal(t, headOf(t, w.dir, car).RotationKeys, []string{have.DIDKey()})
				}
			})
		}
	}
}

// Whose key the buyer holds, the seller's machine keeps the opening of all the same.
func TestSuccessor_OnlyAnOpening(t *testing.T) {
	w := newFlaky(t)
	car := w.car()
	keyFile := filepath.Join(t.TempDir(), "new.key")
	r, err := makeCustodyProof(t.Context(), w.c, custodyRequest{Car: car, To: w.f.Controller, KeyFile: keyFile, Generate: true})
	require.NoError(t, err)
	old := contents(t, keyFilePath(car))
	w.on(func(take func()) { take(); w.down.Store(true) })
	require.Error(t, executeTransfer(t.Context(), w.c, &turnkeyFlags{}, transferArgs{Car: car, To: w.f.Controller, NewKey: r.Key, Proof: r.Proof}, io.Discard))
	w.down.Store(false)
	w.onPost.Store(nil)
	require.NoError(t, settle(t.Context(), w.c, car))
	opening, err := LoadOpening(car)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), opening.Era)
	assert.NoError(t, control.Verify(w.stateOf(car).Current().Commitment, *opening))
	assert.Equal(t, old, contents(t, keyFilePath(car)))
	assert.Empty(t, next(t, car))
}
