package main

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui/signuitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInit(t *testing.T) {
	c := newCLI(t)
	for _, name := range []string{"root-1.seed", "root-2.seed", "receipt.seed"} {
		info, err := os.Stat(c.path(name))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), name)
	}
	// What it made is a list that a registry with those pins takes.
	r := c.ok("key")
	receipt := strings.TrimSpace(r.stdout)
	list := c.entries()
	require.Len(t, list, 1)
	assert.Equal(t, receipt, *list[0].Entry.Key)
	assert.Equal(t, "local", list[0].Entry.Network)
	raw, err := os.ReadFile(c.path("roots.json"))
	require.NoError(t, err)
	pins, err := did.ParseRootPins(raw)
	require.NoError(t, err)
	require.Len(t, pins, 2)
	for i, name := range []string{"root-1.seed", "root-2.seed"} {
		assert.Equal(t, pins[i].Key, strings.TrimSpace(c.ok("key", "--seed-file", c.path(name)).stdout))
	}

	// It never writes over a file, whole registry or not.
	before := map[string]string{}
	files, err := os.ReadDir(c.dir)
	require.NoError(t, err)
	require.Len(t, files, 5)
	for _, f := range files {
		raw, err := os.ReadFile(c.path(f.Name()))
		require.NoError(t, err)
		before[f.Name()] = string(raw)
	}
	unchanged := func() {
		t.Helper()
		for name, content := range before {
			raw, err := os.ReadFile(c.path(name))
			require.NoError(t, err)
			assert.Equal(t, content, string(raw), name)
		}
	}
	args := []string{"init", "--network", "local", "--dir", c.dir}
	c.refused("root-1.seed", args...)
	unchanged()
	assert.Contains(t, c.ok(append(args, "--if-missing")...).stdout, "nothing to do")
	unchanged()
	c.refused("local", "init", "--network", "other", "--dir", c.dir, "--if-missing")

	require.NoError(t, os.Rename(c.path("roots.json"), filepath.Join(t.TempDir(), "gone")))
	delete(before, "roots.json")
	for _, extra := range [][]string{nil, {"--if-missing"}} {
		c.refused("receipt.seed", append(args, extra...)...)
		unchanged()
		_, err := os.Stat(c.path("roots.json"))
		assert.ErrorIs(t, err, os.ErrNotExist)
	}

	fresh := filepath.Join(t.TempDir(), "deep", "registry")
	c.refused("prod", "init", "--network", "prod", "--dir", fresh)
	c.refused("Local", "init", "--network", "Local", "--dir", fresh)
	_, err = os.Stat(fresh)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.Equal(t, 2, c.run("init", "--network", "local").code)
	assert.Equal(t, 2, c.run("init", "--dir", fresh).code)
	c.ok("init", "--network", "local", "--dir", fresh, "--if-missing")

	assert.ErrorIs(t, writeNew(c.path("receipt.seed"), "x", 0o600), os.ErrExist, "nor when the file came in between")
	unchanged()

	// Files of two registries do not make one.
	raw, err = os.ReadFile(filepath.Join(fresh, "receipt.seed"))
	require.NoError(t, err)
	c2 := filepath.Join(t.TempDir(), "mixed")
	c.ok("init", "--network", "local", "--dir", c2)
	require.NoError(t, os.WriteFile(filepath.Join(c2, "receipt.seed"), raw, 0o600))
	c.refused("receipt.seed", "init", "--network", "local", "--dir", c2, "--if-missing")
}

const future = "2099-01-01T00:00:00Z"

// Whoever signs sees the entry, who signs it, and the state before and after.
// None of it is on stdout, which holds the signed entry and nothing else.
func TestSignShowsWhatChanges(t *testing.T) {
	c := newCLI(t)
	first := c.entries()[0].Entry
	k1 := signui.Fingerprint(*first.Key)
	root1 := signui.Fingerprint(strings.TrimSpace(c.ok("key", "--seed-file", c.path("root-1.seed")).stdout))
	root2 := signui.Fingerprint(strings.TrimSpace(c.ok("key", "--seed-file", c.path("root-2.seed")).stdout))
	next, _ := c.newReceiptKey(0x22)

	show := func(args ...string) (string, did.SignedEntry) {
		t.Helper()
		r := c.ok(c.signArgs(args...)...)
		assert.Equal(t, 1, strings.Count(r.stdout, "\n"), "one line, to append to a file")
		return r.stderr, decodeSigned(t, r.stdout)
	}
	sections := func(text string) (before, after string) {
		t.Helper()
		_, rest, ok := strings.Cut(text, "In force before")
		require.True(t, ok, text)
		before, after, ok = strings.Cut(rest, "In force after")
		require.True(t, ok, text)
		return before, after
	}

	text, e := show("--kind", "receiptKey", "--key", next)
	for _, want := range []string{"local", "entry 2", "receiptKey", first.Hash(), signui.Fingerprint(next), "ML-DSA-65", "lastSeq", root1} {
		assert.Contains(t, text, want)
	}
	before, after := sections(text)
	assert.Contains(t, before, k1)
	assert.NotContains(t, before, signui.Fingerprint(next))
	assert.Contains(t, after, k1)
	assert.Contains(t, after, signui.Fingerprint(next))
	assert.Contains(t, after, root2)
	assert.Regexp(t, `(?m)^\* +receipt keys`, after)
	assert.NotRegexp(t, `(?m)^\* +(pqSunset|root keys|checkpoint keys)`, after)
	assert.Equal(t, did.RegistryEntry{N: 2, Network: "local", Prev: first.Hash(), Kind: "receiptKey", Key: &next}, e.Entry)

	text, e = show("--kind", "pqSunset", "--value", future)
	before, after = sections(text)
	assert.Regexp(t, `pqSunset +none`, before)
	assert.Regexp(t, `(?m)^\* +pqSunset +`+future, after)
	assert.Equal(t, future, *e.Entry.Value)

	// The state before is the one after every listed entry.
	c.list(c.ok(c.signArgs("--kind", "receiptKey", "--key", next)...).stdout)
	c.list(c.ok(c.signArgs("--kind", "pqSunset", "--value", future)...).stdout)
	text, e = show("--kind", "receiptKey", "--key", *first.Key, "--last-seq", "41")
	before, after = sections(text)
	assert.Contains(t, before, k1)
	assert.Contains(t, before, future)
	assert.NotContains(t, after, k1)
	assert.Contains(t, after, signui.Fingerprint(next))
	assert.Contains(t, text, "41")
	assert.Equal(t, int64(4), e.Entry.N)
	assert.Equal(t, int64(41), *e.Entry.LastSeq)

	text, e = show("--kind", "pqSunset", "--clear")
	before, after = sections(text)
	assert.Contains(t, before, future)
	assert.Regexp(t, `(?m)^\* +pqSunset +none`, after)
	assert.Nil(t, e.Entry.Value)

	checkpoint := seeded(t, mldsa.MLDSA65(), 0x33).DIDKey()
	text, _ = show("--kind", "checkpointKey", "--key", checkpoint)
	_, after = sections(text)
	assert.Regexp(t, `(?m)^\* +checkpoint keys +`+signui.Fingerprint(checkpoint), after)

	// Without the store there are things that nobody has checked.
	for _, args := range [][]string{{"--kind", "receiptKey", "--key", *first.Key, "--last-seq", "41"}, {"--kind", "pqSunset", "--clear"}} {
		text, _ = show(args...)
		assert.Contains(t, text, "NOT CHECKED")
		assert.Contains(t, text, "registry apply")
	}
}

// Nothing is signed that nobody agreed to.
func TestSignNeedsAConfirmation(t *testing.T) {
	c := newCLI(t)
	args := []string{"sign", "--entries", c.path("entries.json"), "--seed-file", c.path("root-1.seed"), "--kind", "pqSunset", "--value", future}
	c.stdin = "yes\n"
	c.refused("--yes", args...) // piped, not typed
	c.terminal = true
	r := c.ok(args...)
	assert.Contains(t, r.stderr, "Type yes")
	decodeSigned(t, r.stdout)
	for _, answer := range []string{"", "\n", "y\n", "no\n", "YES\n"} {
		c.stdin = answer
		c.refused("not confirmed", args...)
	}
	c.stdin = ""
	c.ok(append(args, "--yes")...)
}

// A sunset that nothing can undo is announced as that.
func TestSignWarnsOfAPermanentSunset(t *testing.T) {
	c := newCLI(t)
	now := time.Now().UTC().Truncate(time.Second)
	c.now = func() time.Time { return now }
	sunset := func(value time.Time, args ...string) string {
		t.Helper()
		return c.ok(c.signArgs(append([]string{"--kind", "pqSunset", "--value", value.Format(timeLayout)}, args...)...)...).stderr
	}
	for _, value := range []time.Time{now.AddDate(-6, 0, 0), now} {
		out := sunset(value)
		assert.Contains(t, out, "WARNING: this is permanent. "+value.Format(timeLayout)+" has passed")
	}
	// Too soon for a second entry to be signed, committed and synced.
	for _, ahead := range []time.Duration{time.Second, 10 * time.Minute, 24*time.Hour - time.Second} {
		out := sunset(now.Add(ahead))
		assert.Contains(t, out, "WARNING: this is as good as permanent", ahead)
		assert.Contains(t, out, now.Add(ahead).Format(timeLayout)+" is less than 24 hours away")
	}
	out := sunset(now.Add(24 * time.Hour))
	assert.NotContains(t, out, "WARNING")
	assert.Contains(t, out, "permanent from "+now.Add(24*time.Hour).Format(timeLayout)+" on")
	// What counts is the time from which the entry is in force.
	assert.Contains(t, sunset(now.Add(48*time.Hour), "--at", now.Add(30*time.Hour).Format(timeLayout)), "WARNING: this is as good as permanent")
	// Clearing one is no danger of this kind.
	soon := now.Add(time.Hour)
	c.list(c.ok(c.signArgs("--kind", "pqSunset", "--value", soon.Format(timeLayout))...).stdout)
	assert.NotContains(t, c.ok(c.signArgs("--kind", "pqSunset", "--clear")...).stderr, "WARNING")

	// A sunset that is in force, and will have passed when the entry is applied.
	later := now.Add(2 * time.Hour).Format(timeLayout)
	c.refused("cannot be loosened", c.signArgs("--kind", "pqSunset", "--clear", "--at", later)...)
	assert.Equal(t, 2, c.run(c.signArgs("--kind", "pqSunset", "--clear", "--at", "2020-01-01T00:00:00Z")...).code, "it cannot be applied in the past")
}

// A retired key never comes back, and a root that is retired is out at once,
// whatever its lastSeq is. The roots are what everything else rests on.
func TestSignWarnsOfWhatIsFinal(t *testing.T) {
	c := newCLI(t)
	const final = "WARNING: this is final"
	k1 := *c.entries()[0].Entry.Key
	next, _ := c.newReceiptKey(0x22)
	r := c.ok(c.signArgs("--kind", "receiptKey", "--key", next)...)
	assert.NotContains(t, r.stderr, "WARNING", "a new receipt key can be retired again")
	c.list(r.stdout)
	r = c.ok(c.signArgs("--kind", "receiptKey", "--key", k1, "--last-seq", "7")...)
	assert.Contains(t, r.stderr, "retires a receipt key for good: it is valid up to seq 7")
	assert.Contains(t, r.stderr, final)
	assert.Contains(t, r.stderr, "503", "what a pod does that still has it")

	checkpoint := seeded(t, mldsa.MLDSA65(), 0x23).DIDKey()
	c.list(c.ok(c.signArgs("--kind", "checkpointKey", "--key", checkpoint)...).stdout)
	r = c.ok(c.signArgs("--kind", "checkpointKey", "--key", checkpoint, "--last-seq", "7")...)
	assert.Contains(t, r.stderr, "retires a checkpoint key for good")
	assert.Contains(t, r.stderr, final)

	// Both holders of a root are warned, as each is asked on their own.
	root3 := seeded(t, mldsa.MLDSA87(), 0x44).DIDKey()
	r = c.ok(c.signArgs("--kind", "rootKey", "--key", root3)...)
	assert.Contains(t, r.stderr, "WARNING: this changes who can sign entries")
	assert.NotContains(t, r.stderr, final)
	r = c.ok(c.cosignArgs(c.file(r.stdout))...)
	assert.Contains(t, r.stderr, "WARNING: this changes who can sign entries")
	c.list(r.stdout)
	root2 := strings.TrimSpace(c.ok("key", "--seed-file", c.path("root-2.seed")).stdout)
	r = c.ok(c.signArgs("--kind", "rootKey", "--key", root2, "--last-seq", "7")...)
	for _, out := range []string{r.stderr, c.ok(c.cosignArgs(c.file(r.stdout))...).stderr} {
		assert.Contains(t, out, "retires a root key for good: it signs no entry after this one")
		assert.NotContains(t, out, "valid up to seq")
		assert.Contains(t, out, final)
	}
}

func TestSignCommandLines(t *testing.T) {
	c := newCLI(t)
	key, _ := c.newReceiptKey(0x22)
	usage := func(says string, args ...string) {
		t.Helper()
		r := c.run(args...)
		assert.Equal(t, 2, r.code, "%s", r.stderr)
		assert.Contains(t, r.stderr, says)
		assert.Empty(t, r.stdout)
	}
	usage("--entries", "sign", "--kind", "pqSunset", "--clear", "--seed-file", c.path("root-1.seed"))
	usage("--kms-key", "sign", "--entries", c.path("entries.json"), "--kind", "pqSunset", "--clear")
	usage("--kms-key", c.signArgs("--kind", "pqSunset", "--clear", "--kms-key", "arn")...)
	usage("--kind", c.signArgs()...)
	usage("sunset", c.signArgs("--kind", "sunset", "--clear")...)
	usage("--value", c.signArgs("--kind", "pqSunset")...)
	usage("--clear", c.signArgs("--kind", "pqSunset", "--clear", "--value", future)...)
	usage("--key", c.signArgs("--kind", "pqSunset", "--clear", "--key", key)...)
	usage("--last-seq", c.signArgs("--kind", "pqSunset", "--clear", "--last-seq", "3")...)
	usage("--head-seq", c.signArgs("--kind", "receiptKey", "--key", key, "--head-seq", "3")...)
	usage("--at", c.signArgs("--kind", "pqSunset", "--clear", "--at", "tomorrow")...)
	for _, kind := range []string{"receiptKey", "checkpointKey", "rootKey", "receiptRecovery"} {
		usage("--key", c.signArgs("--kind", kind)...)
		usage("--value", c.signArgs("--kind", kind, "--key", key, "--value", future)...)
		usage("--clear", c.signArgs("--kind", kind, "--key", key, "--clear")...)
	}
	// Two values that would weaken a recovery if they were mistyped.
	usage("--last-seq", c.signArgs("--kind", "receiptRecovery", "--key", key, "--last-seq", "3")...)
	usage("--at", c.signArgs("--kind", "receiptRecovery", "--key", key, "--head-seq", "3", "--at", future)...)
	usage("--cosign", c.cosignArgs(c.file("{}"), "--kind", "pqSunset")...)
	usage("unexpected argument", c.signArgs("--kind", "pqSunset", "--clear", "now")...)
	assert.Equal(t, 0, c.run("sign", "-h").code)
	usage("usage: did-directory registry")
	usage("unknown command", "resign")
}

// What no log could take is refused before a root key signs it.
func TestSignRefusals(t *testing.T) {
	c := newCLI(t)
	key, _ := c.newReceiptKey(0x22)
	c.refused("YYYY-MM-DDTHH:MM:SSZ", c.signArgs("--kind", "pqSunset", "--value", "2099-01-01")...)
	c.refused("in force already", c.signArgs("--kind", "pqSunset", "--clear")...)
	c.refused("named that key", c.signArgs("--kind", "receiptKey", "--key", *c.entries()[0].Entry.Key)...)
	c.refused("no receipt key in force", c.signArgs("--kind", "receiptKey", "--key", *c.entries()[0].Entry.Key, "--last-seq", "4")...)
	c.refused("not in force", c.signArgs("--kind", "receiptKey", "--key", key, "--last-seq", "4")...)

	// A key that is no root signs nothing, and its name is told.
	_, stranger := c.newReceiptKey(0x23)
	name := signui.Fingerprint(strings.TrimSpace(c.ok("key", "--seed-file", stranger).stdout))
	args := []string{"sign", "--entries", c.path("entries.json"), "--seed-file", stranger, "--yes", "--kind", "pqSunset", "--value", future}
	for _, what := range [][]string{args, append(args[:len(args)-4:len(args)-4], "--kind", "rootKey", "--key", seeded(t, mldsa.MLDSA87(), 0x44).DIDKey())} {
		r := c.refused("no root in force", what...)
		assert.Contains(t, r.stderr, name)
		assert.NotContains(t, r.stderr, "In force before", "nobody is asked about it")
	}

	c.refused("entries", append(c.signArgs("--kind", "pqSunset", "--value", future), "--entries", c.path("none"))...)
	c.refused("in order", append(c.signArgs("--kind", "pqSunset", "--value", future), "--entries",
		c.file(string(marshal(t, []did.SignedEntry{c.entries()[0], c.entries()[0]}))))...)
	forged := c.entries()
	forged[0].Sigs[0].Sig = forged[0].Sigs[0].Sig[:10] + "AAAA" + forged[0].Sigs[0].Sig[14:]
	c.refused("entry 1 of the list", append(c.signArgs("--kind", "pqSunset", "--value", future), "--entries", c.file(string(marshal(t, forged))))...)

	t.Setenv("REGISTRY_NETWORK", "other")
	c.refused("network", c.signArgs("--kind", "pqSunset", "--value", future)...)
	t.Setenv("REGISTRY_NETWORK", "")
	c.refused("REGISTRY_NETWORK", c.signArgs("--kind", "pqSunset", "--value", future)...)
}

// An entry comes from somebody else, the holder of the other root or whoever keeps the
// list. None of its texts reaches the terminal as it is, also where the entry is refused.
// clean checks that of all output.
func TestSignShowsNothingRaw(t *testing.T) {
	c := newCLI(t)
	key := seeded(t, mldsa.MLDSA87(), 0x44).DIDKey()
	half := decodeSigned(t, c.ok(c.signArgs("--kind", "rootKey", "--key", key)...).stdout)
	var odd string
	fields := map[string]func(e *did.SignedEntry){
		"kind":      func(e *did.SignedEntry) { e.Entry.Kind = odd },
		"network":   func(e *did.SignedEntry) { e.Entry.Network = odd },
		"prev":      func(e *did.SignedEntry) { e.Entry.Prev = odd },
		"key":       func(e *did.SignedEntry) { e.Entry.Key = &odd },
		"value":     func(e *did.SignedEntry) { e.Entry.Value = &odd },
		"root":      func(e *did.SignedEntry) { e.Sigs[0].Root = odd },
		"signature": func(e *did.SignedEntry) { e.Sigs[0].Sig = odd },
		"the value of a recovery": func(e *did.SignedEntry) {
			last := int64(1)
			e.Entry.Kind, e.Entry.Value, e.Entry.LastSeq = did.KindReceiptRecovery, &odd, &last
		},
	}
	for name, edit := range fields {
		t.Run(name, func(t *testing.T) {
			for _, odd = range []string{signuitest.Hostile, signuitest.Flood} {
				e := did.SignedEntry{Entry: half.Entry, Sigs: slices.Clone(half.Sigs)}
				edit(&e)
				c.refused("registry sign: ", c.cosignArgs(c.file(string(marshal(t, e))))...)
				list := c.file(string(marshal(t, append(c.entries(), e))))
				c.refused("registry sign: ", "sign", "--entries", list, "--seed-file", c.path("root-1.seed"), "--yes", "--kind", "pqSunset", "--value", future)
			}
		})
	}
	c.refused(signuitest.Shown, c.cosignArgs(c.file(string(marshal(t, map[string]any{"entry": map[string]any{signuitest.Hostile: 1}}))))...)

	path := filepath.Join(t.TempDir(), signuitest.Hostile)
	c.refused(signuitest.Shown, c.cosignArgs(path)...)
	c.refused(signuitest.Shown, "sign", "--entries", path, "--seed-file", c.path("root-1.seed"), "--yes", "--kind", "pqSunset", "--value", future)
	c.refused(signuitest.Shown, "sign", "--entries", c.path("entries.json"), "--seed-file", path, "--yes", "--kind", "pqSunset", "--value", future)
	raw, err := os.ReadFile(c.path("entries.json"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte("[]"), 0o600))
	c.refused(signuitest.Shown+"\" does not hold one signed entry", c.cosignArgs(path)...)
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	shown := c.ok("sign", "--entries", path, "--seed-file", c.path("root-1.seed"), "--yes", "--kind", "pqSunset", "--value", future).stderr
	assert.Contains(t, signuitest.Squeeze(shown), signuitest.Squeeze(signuitest.Shown))
	c.refused(signuitest.Shown, "sign", "--entries", c.path("entries.json"), "--kms-key", signuitest.Hostile, "--yes", "--kind", "pqSunset", "--value", future)
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

// On prod a root key is never in a file. KMS signs there, in the region of the key,
// and entry 1 of a log that is still empty.
func TestSignOnProd(t *testing.T) {
	c := newCLI(t)
	const arn1 = "arn:aws:kms:eu-west-3:000000000000:key/root-1"
	root, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	receipt, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	c.kms.keys = map[string]*mldsa.PrivateKey{arn1: root, "arn:receipt": receipt}
	t.Setenv("REGISTRY_NETWORK", "prod")
	t.Setenv("REGISTRY_ROOT_KEYS_FILE", "")
	rootKey := strings.TrimSpace(c.ok("key", "--kms-key", arn1).stdout)
	t.Setenv("REGISTRY_ROOT_KEYS", string(marshal(t, []did.RootPin{{Key: rootKey, FromN: 1}})))
	key, _ := c.newReceiptKey(0x22)
	empty := c.file("[]")

	args := []string{"sign", "--entries", empty, "--kind", "receiptKey", "--key", key, "--yes"}
	c.refused("--seed-file", append(args, "--seed-file", c.path("root-1.seed"))...)
	assert.Zero(t, c.kms.signed)
	e := decodeSigned(t, c.ok(append(args, "--kms-key", arn1)...).stdout)
	assert.Equal(t, 1, c.kms.signed)
	assert.Equal(t, did.RegistryEntry{N: 1, Network: "prod", Kind: "receiptKey", Key: &key}, e.Entry)
	assert.Equal(t, rootKey, e.Sigs[0].Root)
	for _, region := range c.kms.regions {
		assert.Equal(t, "eu-west-3", region)
	}
	signed := c.kms.signed
	c.kms.signErr = errors.New(signuitest.Hostile)
	c.refused(signuitest.Shown, append(args, "--kms-key", arn1)...)
	c.kms.signErr = errors.New(signuitest.Flood)
	c.refused("(cut: the first 600 of 7", append(args, "--kms-key", arn1)...)
	c.kms.signErr, c.kms.signed = nil, signed
	c.refused("ML-DSA-87", append(args, "--kms-key", "arn:receipt")...)
	c.refused("NotFound", append(args, "--kms-key", "arn:none")...)
	assert.Equal(t, 1, c.kms.signed)
}

// A change of the roots goes from the holder of one to the holder of the other,
// who sees the entry before signing it too.
func TestSignCosign(t *testing.T) {
	c := newCLI(t)
	root3 := seeded(t, mldsa.MLDSA87(), 0x44).DIDKey()
	r := c.ok(c.signArgs("--kind", "rootKey", "--key", root3)...)
	assert.Contains(t, r.stderr, "--cosign")
	half := decodeSigned(t, r.stdout)
	require.Len(t, half.Sigs, 1)
	path := c.file(r.stdout)

	r = c.ok(c.cosignArgs(path)...)
	assert.Contains(t, r.stderr, signui.Fingerprint(root3))
	assert.Contains(t, r.stderr, signui.Fingerprint(half.Sigs[0].Root))
	assert.Contains(t, r.stderr, "In force after")
	whole := decodeSigned(t, r.stdout)
	assert.Equal(t, half.Entry, whole.Entry)
	require.Len(t, whole.Sigs, 2)
	assert.Equal(t, half.Sigs[0], whole.Sigs[0])

	c.refused("not confirmed", "sign", "--entries", c.path("entries.json"), "--seed-file", c.path("root-2.seed"), "--cosign", path)
	c.refused("signed it already", "sign", "--entries", c.path("entries.json"), "--seed-file", c.path("root-1.seed"), "--cosign", path, "--yes")
	c.refused("2 signatures", c.cosignArgs(c.file(r.stdout))...)
	one := c.ok(c.signArgs("--kind", "pqSunset", "--value", future)...).stdout
	c.refused("takes one signature", c.cosignArgs(c.file(one))...)
	c.refused("--cosign", c.cosignArgs(c.path("none"))...)

	// The first signature is checked before the second key is used.
	bad := half
	bad.Sigs = []did.RootSig{{Root: half.Sigs[0].Root, Sig: half.Sigs[0].Sig[:10] + "AAAA" + half.Sigs[0].Sig[14:]}}
	r2 := c.refused("root signature [0]", c.cosignArgs(c.file(string(marshal(t, bad))))...)
	assert.NotContains(t, r2.stderr, "In force before", "nobody is asked about it")
	swapped := half
	other := seeded(t, mldsa.MLDSA87(), 0x45).DIDKey()
	swapped.Entry.Key = &other
	c.refused("root signature [0]", c.cosignArgs(c.file(string(marshal(t, swapped))))...)

	c.list(r.stdout)
	assert.Len(t, c.entries(), 2)
	c.refused("number 2, the next one is 3", c.cosignArgs(path)...)
	// The new root signs from here on.
	stateAfter := c.ok(c.signArgs("--kind", "pqSunset", "--value", future)...).stderr
	assert.Contains(t, stateAfter, signui.Fingerprint(root3))
}

// A recovery says itself when it was signed and for which end of the log.
func TestSignRecovery(t *testing.T) {
	c := newCLI(t)
	key, _ := c.newReceiptKey(0x22)
	c.refused("--head-seq", c.signArgs("--kind", "receiptRecovery", "--key", key)...)
	at := time.Now().UTC().Truncate(time.Second)
	r := c.ok(c.signArgs("--kind", "receiptRecovery", "--key", key, "--head-seq", "57")...)
	e := decodeSigned(t, r.stdout)
	assert.Equal(t, int64(57), *e.Entry.LastSeq)
	signedAt, err := time.Parse("2006-01-02T15:04:05Z", *e.Entry.Value)
	require.NoError(t, err)
	assert.False(t, signedAt.Before(at))
	assert.WithinDuration(t, time.Now(), signedAt, 5*time.Second)
	assert.Contains(t, r.stderr, "stopped")
	assert.Contains(t, r.stderr, *e.Entry.Value)
	assert.Contains(t, r.stderr, "57")
	assert.Contains(t, r.stderr, signui.Fingerprint(*c.entries()[0].Entry.Key))
	r = c.ok(c.cosignArgs(c.file(r.stdout))...)
	assert.Contains(t, r.stderr, "stopped")
	c.list(r.stdout)
	c.ok(c.signArgs("--kind", "pqSunset", "--value", future)...)
}

// The date of a recovery is what keeps a thief of the new key from moving it back
// before a sunset. The second signer is the only check on it.
func TestCosignComparesTheDateOfARecovery(t *testing.T) {
	c := newCLI(t)
	now := time.Now().UTC().Truncate(time.Second)
	c.now = func() time.Time { return now }
	key, _ := c.newReceiptKey(0x22)
	r := c.ok(c.signArgs("--kind", "receiptRecovery", "--key", key, "--head-seq", "57")...)
	assert.NotContains(t, r.stderr, "it is dated", "who signs first dates it")
	assert.Contains(t, r.stderr, "for good", "the receipt keys before it do not come back")
	half := c.file(r.stdout)
	cosign := func(at time.Time) string {
		t.Helper()
		c.now = func() time.Time { return at }
		r := c.ok(c.cosignArgs(half)...)
		assert.Len(t, decodeSigned(t, r.stdout).Sigs, 2)
		return r.stderr
	}
	for _, after := range []time.Duration{0, 5 * time.Minute} {
		assert.NotContains(t, cosign(now.Add(after)), "it is dated", after)
	}
	for _, after := range []time.Duration{5*time.Minute + time.Second, 40 * 24 * time.Hour} {
		out := cosign(now.Add(after))
		assert.Contains(t, out, "WARNING: it is dated "+now.Format(timeLayout)+", which is "+after.String()+" before now")
		assert.Contains(t, out, "sunset", "the danger")
	}
	for _, before := range []time.Duration{time.Second, 3 * time.Hour} {
		out := cosign(now.Add(-before))
		assert.Contains(t, out, "WARNING: it is dated "+now.Format(timeLayout)+", which is "+before.String()+" after now")
		assert.Contains(t, out, "refuses it until then", "what it costs")
	}

	// With the database at hand, now is the later one of the two clocks.
	dsn := c.database()
	st := c.pod(dsn, c.path("receipt.seed"))
	_, err := st.ApplyEntry(context.Background(), c.entries()[0], false)
	require.NoError(t, err)
	c.now = func() time.Time { return time.Now().Add(-time.Hour) }
	half = c.file(c.ok(c.signArgs("--kind", "receiptRecovery", "--key", key)...).stdout)
	assert.NotContains(t, c.ok(c.cosignArgs(half)...).stderr, "it is dated")
}

// With the database at hand an entry is judged where it will stand: after the
// records there are, at the time that the database gives.
func TestSignAgainstTheStore(t *testing.T) {
	c := newCLI(t)
	dsn := c.database()
	c.refused("no registry", c.signArgs("--kind", "pqSunset", "--value", future)...)
	st := c.pod(dsn, c.path("receipt.seed"))
	_, err := st.ApplyEntry(context.Background(), c.entries()[0], false)
	require.NoError(t, err)
	next, _ := c.newReceiptKey(0x22)
	k1 := *c.entries()[0].Entry.Key
	add := c.list(c.ok(c.signArgs("--kind", "receiptKey", "--key", next)...).stdout)

	// Listed, and not stored yet: it is taken into account, and said.
	r := c.ok(c.signArgs("--kind", "pqSunset", "--value", future)...)
	assert.Contains(t, r.stderr, "does not hold entry 2")
	c.refused("does not hold entry 2", c.signArgs("--kind", "receiptRecovery", "--key", seeded(t, mldsa.MLDSA65(), 0x23).DIDKey())...)

	_, err = st.ApplyEntry(context.Background(), add, false)
	require.NoError(t, err)
	last := mustWrite(t, c.pod(dsn, c.path("receipt.seed")), 1)

	retire := func(lastSeq int64) []string {
		return c.signArgs("--kind", "receiptKey", "--key", k1, "--last-seq", strconv.FormatInt(lastSeq, 10))
	}
	r = c.ok(retire(last)...)
	assert.NotContains(t, r.stderr, "NOT CHECKED")
	c.refused("the key signed up to", retire(last-1)...)
	c.refused("the key signed up to", retire(last+100)...)

	// A recovery takes the end of the log from the store, and is void after the
	// next record.
	fresh := seeded(t, mldsa.MLDSA65(), 0x24).DIDKey()
	assert.Equal(t, 2, c.run(c.signArgs("--kind", "receiptRecovery", "--key", fresh, "--head-seq", "57")...).code)
	r = c.ok(c.signArgs("--kind", "receiptRecovery", "--key", fresh)...)
	assert.Equal(t, last, *decodeSigned(t, r.stdout).Entry.LastSeq)
	half := c.file(r.stdout)
	c.ok(c.cosignArgs(half)...)
	mustWrite(t, c.pod(dsn, c.path("receipt.seed")), 2)
	c.refused("signed for a log that ends at", c.cosignArgs(half)...)

	// Of the two clocks the later one counts. A recovery dated too early is weaker,
	// and nothing could tell. One dated too late is refused until its time has come.
	for _, off := range []time.Duration{-time.Hour, time.Hour} {
		c.now = func() time.Time { return time.Now().Add(off) }
		signedAt, err := time.Parse(timeLayout, *decodeSigned(t, c.ok(c.signArgs("--kind", "receiptRecovery", "--key", fresh)...).stdout).Entry.Value)
		require.NoError(t, err)
		assert.WithinDuration(t, time.Now().Add(max(off, 0)), signedAt, 10*time.Second)
	}
	c.now = time.Now

	// An old copy of the list would give the new entry a number that is taken.
	c.writeEntries(c.entries()[:1])
	c.refused("the database holds entry 2", c.signArgs("--kind", "pqSunset", "--value", future)...)
}

// The file does not say when its entries were applied. One that loosened a sunset
// in time stays good after that sunset would have passed. An entry that is still
// to be applied has no such excuse.
func TestSignTakesAListThatWasApplied(t *testing.T) {
	c := newCLI(t)
	raw, err := config.ReadSeed(c.path("root-1.seed"))
	require.NoError(t, err)
	root, err := rootKey(raw)
	require.NoError(t, err)
	add := func(value *string) {
		t.Helper()
		list := c.entries()
		last := list[len(list)-1].Entry
		e, err := did.SignEntry(context.Background(), did.RegistryEntry{N: last.N + 1, Network: "local", Prev: last.Hash(), Kind: "pqSunset", Value: value}, root)
		require.NoError(t, err)
		c.writeEntries(append(list, *e))
	}
	passed := "2020-01-01T00:00:00Z"
	add(&passed)
	add(nil)
	c.ok(c.signArgs("--kind", "pqSunset", "--value", future)...)

	dsn := c.database()
	st := c.pod(dsn, c.path("receipt.seed"))
	for _, e := range c.entries()[:2] {
		_, err := st.ApplyEntry(context.Background(), e, false)
		require.NoError(t, err)
	}
	c.refused("entry 3 of the list", c.signArgs("--kind", "pqSunset", "--value", future)...)
}
