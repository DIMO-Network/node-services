package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui/signuitest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func stored(t *testing.T, st store.Store) []store.EntryRecord {
	t.Helper()
	entries, err := st.Entries(context.Background())
	require.NoError(t, err)
	return entries
}

func headSeq(t *testing.T, st store.Store) int64 {
	t.Helper()
	seq, err := st.HeadSeq(context.Background())
	require.NoError(t, err)
	return seq
}

// restore takes the database back to the backup made when its log ended at seq.
func restore(t *testing.T, dsn string, seq int64) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(ctx) }()
	for _, table := range []string{"operations", "registry_entries"} {
		_, err := conn.Exec(ctx, "DELETE FROM "+table+" WHERE seq > $1", seq)
		require.NoError(t, err)
	}
	_, err = conn.Exec(ctx, `SELECT setval(pg_get_serial_sequence('operations', 'seq'), $1)`, seq)
	require.NoError(t, err)
}

func at(seq int64) string { return "seq " + strconv.FormatInt(seq, 10) }

func TestApplyIsIdempotentAndOrdered(t *testing.T) {
	c := newCLI(t)
	dsn := c.database()
	r := c.ok("apply")
	st := c.pod(dsn, c.path("receipt.seed"))
	first := stored(t, st)
	require.Len(t, first, 1)
	line := func(rec store.EntryRecord) string {
		return fmt.Sprintf("entry %d (%s) stored at seq %d, createdAt %s", rec.Entry.Entry.N, rec.Entry.Entry.Kind, rec.Seq, did.FormatCreatedAt(rec.CreatedAt))
	}
	assert.Contains(t, r.stdout, line(first[0]))
	require.NoError(t, st.WriteReady(context.Background()))

	r = c.ok("apply")
	assert.NotContains(t, r.stdout, "stored at")
	assert.Contains(t, r.stdout, "nothing to apply")
	assert.Equal(t, first, stored(t, st))

	// Between the entries of one run there may be records already.
	mustWrite(t, st, 1)
	key, _ := c.newReceiptKey(0x22)
	c.list(c.ok(c.signArgs("--kind", "receiptKey", "--key", key)...).stdout)
	c.list(c.ok(c.signArgs("--kind", "pqSunset", "--value", future)...).stdout)
	r = c.ok("apply")
	entries := stored(t, st)
	require.Len(t, entries, 3)
	assert.NotContains(t, r.stdout, "entry 1 ")
	assert.Less(t, strings.Index(r.stdout, line(entries[1])), strings.Index(r.stdout, line(entries[2])))
	assert.Contains(t, r.stdout, line(entries[1]))

	// The same entry with another root's signature is no other entry.
	list := c.entries()
	t.Setenv("DATABASE_URL", "")
	args := c.signArgs("--kind", "pqSunset", "--value", future)
	args[2], args[4] = c.file(string(marshal(t, list[:2]))), c.path("root-2.seed")
	resigned := decodeSigned(t, c.ok(args...).stdout)
	require.NotEqual(t, list[2].Sigs, resigned.Sigs)
	c.writeEntries([]did.SignedEntry{list[0], list[1], resigned})
	t.Setenv("DATABASE_URL", dsn)
	c.ok("apply")
	assert.Equal(t, entries, stored(t, st))
}

func TestApplyRefusals(t *testing.T) {
	c := newCLI(t)
	c.refused("DATABASE_URL", "apply")
	list := c.entries()
	sunset := decodeSigned(t, c.ok(c.signArgs("--kind", "pqSunset", "--value", future)...).stdout)
	dsn := c.database()
	c.writeEntries(nil)
	c.refused("empty", "apply")
	c.writeEntries([]did.SignedEntry{list[0], list[0]})
	c.refused("place 2", "apply")
	c.writeEntries(list)

	t.Setenv("RECEIPT_KEY_SEED_FILE", "")
	c.refused("RECEIPT_KEY_KMS_CIPHERTEXT", "apply")
	_, other := c.newReceiptKey(0x22)
	t.Setenv("RECEIPT_KEY_SEED_FILE", other)
	r := c.refused("entry 1", "apply")
	assert.Contains(t, r.stderr, signui.Fingerprint(*list[0].Entry.Key), "the key that it takes")
	t.Setenv("RECEIPT_KEY_SEED_FILE", c.path("receipt.seed"))

	t.Setenv("UPSTREAM_URL", "http://directory.example")
	t.Setenv("RECEIPT_KEY_SEED_FILE", "")
	c.refused("mirror", "apply")
	t.Setenv("UPSTREAM_URL", "")
	st := c.pod(dsn, c.path("receipt.seed"))
	assert.Empty(t, stored(t, st))
	assert.Equal(t, 2, c.run("apply", "now").code)

	// The entries before a bad one are in place, and it is named.
	bad := sunset
	bad.Sigs = []did.RootSig{{Root: sunset.Sigs[0].Root, Sig: list[0].Sigs[0].Sig}}
	c.writeEntries([]did.SignedEntry{list[0], bad})
	r = c.run("apply")
	assert.Equal(t, 1, r.code)
	assert.Contains(t, r.stdout, "entry 1 (receiptKey) stored at")
	assert.Contains(t, r.stderr, "entry 2")
	require.Len(t, stored(t, st), 1)

	// All is stored, but a pod with this receipt key could not write.
	c.writeEntries(list)
	t.Setenv("RECEIPT_KEY_SEED_FILE", other)
	r = c.run("apply")
	assert.Equal(t, 1, r.code)
	assert.Contains(t, r.stderr, "receipt key is not in force")
}

// The list is append-only. A deployment that lost an entry, or changed one, says so
// before it applies anything.
func TestApplyFailsWhenTheChartDroppedAnEntry(t *testing.T) {
	c := newCLI(t)
	dsn := c.database()
	c.ok("apply")
	key, _ := c.newReceiptKey(0x22)
	add := c.list(c.ok(c.signArgs("--kind", "receiptKey", "--key", key)...).stdout)
	c.ok("apply")
	st := c.pod(dsn, c.path("receipt.seed"))
	before := headSeq(t, st)

	whole := c.entries()
	c.writeEntries(whole[:1])
	r := c.refused("the database holds entry 2", "apply")
	assert.Contains(t, signuitest.Squeeze(r.stderr), signuitest.Squeeze("somebody else applied it"), "a thief of a root key, for one")

	// Another entry 2, with a third after it that would fit.
	c.writeEntries(whole[:1])
	t.Setenv("DATABASE_URL", "")
	other := c.list(c.ok(c.signArgs("--kind", "pqSunset", "--value", future)...).stdout)
	c.list(c.ok(c.signArgs("--kind", "receiptKey", "--key", *add.Entry.Key)...).stdout)
	t.Setenv("DATABASE_URL", dsn)
	r = c.refused("entry 2 of the list is not the one the database holds", "apply")
	assert.Contains(t, r.stderr, other.Entry.Hash())
	assert.Equal(t, before, headSeq(t, st))
	c.writeEntries(whole)
	c.ok("apply")
}

// After a restore that lost records, an entry's lastSeq can lie past the end of what
// is left. It is the operator who says that this is why, and sees how far the log
// will jump.
func TestApplyAfterARestoreReopensTheGate(t *testing.T) {
	for _, kind := range []string{"retire", "recovery"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			c := newCLI(t)
			dsn := c.database()
			c.ok("apply")
			k1 := *c.entries()[0].Entry.Key
			pod := c.pod(dsn, c.path("receipt.seed"))
			next, seed := c.newReceiptKey(0x22)
			if kind == "retire" {
				c.list(c.ok(c.signArgs("--kind", "receiptKey", "--key", next)...).stdout)
				c.ok("apply")
			}
			backup := mustWrite(t, pod, 1)
			for i := 2; i < 10; i++ {
				mustWrite(t, c.pod(dsn, c.path("receipt.seed")), i)
			}
			last := headSeq(t, pod)
			require.Greater(t, last, backup)
			if kind == "retire" {
				c.list(c.ok(c.signArgs("--kind", "receiptKey", "--key", k1, "--last-seq", strconv.FormatInt(last, 10))...).stdout)
			} else {
				half := c.ok(c.signArgs("--kind", "receiptRecovery", "--key", next)...)
				c.list(c.ok(c.cosignArgs(c.file(half.stdout))...).stdout)
			}
			t.Setenv("RECEIPT_KEY_SEED_FILE", seed)
			c.ok("apply")
			mustWrite(t, c.pod(dsn, seed), 10)

			restore(t, dsn, backup)
			after := c.pod(dsn, seed)
			assert.ErrorIs(t, after.WriteReady(ctx), store.ErrWriteGate)
			r := c.refused("--after-restore", "apply")
			assert.Contains(t, r.stderr, at(last))
			assert.Contains(t, r.stderr, at(backup))
			r = c.refused("--yes", "apply", "--after-restore")
			assert.Contains(t, r.stderr, fmt.Sprintf("from seq %d to seq %d", backup, last))
			c.terminal, c.stdin = true, "no\n"
			c.refused("not confirmed", "apply", "--after-restore")
			assert.Equal(t, backup, headSeq(t, after))

			if kind == "retire" {
				c.stdin = "yes\n"
				r = c.ok("apply", "--after-restore")
			} else {
				c.terminal = false
				r = c.ok("apply", "--after-restore", "--yes")
			}
			assert.Contains(t, r.stdout, "stored at "+at(last+1))
			require.NoError(t, after.WriteReady(ctx))
			assert.Equal(t, last+2, mustWrite(t, after, 11))

			// The flag asks for nothing when no entry needs it.
			c.terminal = false
			c.ok("apply", "--after-restore")
		})
	}
}

// Without a restore the same refusal means a mistyped lastSeq, or a straggler.
func TestApplySaysWhyARetireIsRefused(t *testing.T) {
	c := newCLI(t)
	dsn := c.database()
	c.ok("apply")
	k1 := *c.entries()[0].Entry.Key
	next, seed := c.newReceiptKey(0x22)
	c.list(c.ok(c.signArgs("--kind", "receiptKey", "--key", next)...).stdout)
	c.ok("apply")
	straggler := c.pod(dsn, c.path("receipt.seed"))
	last := mustWrite(t, straggler, 1)
	c.list(c.ok(c.signArgs("--kind", "receiptKey", "--key", k1, "--last-seq", strconv.FormatInt(last, 10))...).stdout)
	mustWrite(t, straggler, 2)
	t.Setenv("RECEIPT_KEY_SEED_FILE", seed)
	r := c.refused("entry 3", "apply")
	assert.Contains(t, r.stderr, "sign the entry again")
	assert.NotContains(t, r.stderr, "--after-restore")
}

// A recovery that a late record made void is not repaired by any flag.
func TestApplySaysWhyARecoveryIsVoid(t *testing.T) {
	c := newCLI(t)
	dsn := c.database()
	c.ok("apply")
	pod := c.pod(dsn, c.path("receipt.seed"))
	next, seed := c.newReceiptKey(0x22)
	half := c.ok(c.signArgs("--kind", "receiptRecovery", "--key", next)...)
	c.list(c.ok(c.cosignArgs(c.file(half.stdout))...).stdout)
	mustWrite(t, pod, 1) // It was not stopped.
	t.Setenv("RECEIPT_KEY_SEED_FILE", seed)
	for _, args := range [][]string{{"apply"}, {"apply", "--after-restore", "--yes"}} {
		r := c.refused("entry 2", args...)
		assert.Contains(t, r.stderr, "with a new key")
	}
}

// On prod the receipt key comes out of KMS, for the Job as for the pods.
func TestApplyOnProd(t *testing.T) {
	c := newCLI(t)
	const arn1 = "arn:aws:kms:eu-west-3:000000000000:key/root-1"
	root, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	c.kms.keys = map[string]*mldsa.PrivateKey{arn1: root}
	c.kms.ciphertext, c.kms.plaintext = []byte("wrapped"), bytes.Repeat([]byte{0x5c}, 32)
	c.secrets = append(c.secrets, c.kms.plaintext)
	t.Setenv("REGISTRY_NETWORK", "prod")
	t.Setenv("RECEIPT_KEY_SEED_FILE", "")
	t.Setenv("RECEIPT_KEY_KMS_CIPHERTEXT", base64.StdEncoding.EncodeToString(c.kms.ciphertext))
	t.Setenv("REGISTRY_ROOT_KEYS_FILE", c.file(string(marshal(t, []did.RootPin{{Key: strings.TrimSpace(c.ok("key", "--kms-key", arn1).stdout), FromN: 1}}))))
	receipt := strings.TrimSpace(c.ok("key").stdout)
	assert.Equal(t, seeded(t, mldsa.MLDSA65(), 0x5c).DIDKey(), receipt)

	c.writeEntries(nil)
	c.list(c.ok("sign", "--entries", c.path("entries.json"), "--kind", "receiptKey", "--key", receipt, "--kms-key", arn1, "--yes").stdout)
	c.database()
	assert.Contains(t, c.ok("apply").stdout, "entry 1 (receiptKey) stored at seq 1")
	assert.Contains(t, c.ok("status").stdout, "prod")
}

// The freeze is for a night when nothing else may be right: a pod of a wrong
// version, without its list of entries, with a KMS that does not answer.
func TestFreezeNeedsOnlyTheDatabase(t *testing.T) {
	c := newCLI(t)
	dsn := c.database()
	c.ok("apply")
	pod := c.pod(dsn, c.path("receipt.seed"))
	mustWrite(t, pod, 1)
	for _, name := range []string{"REGISTRY_NETWORK", "REGISTRY_ROOT_KEYS", "REGISTRY_ROOT_KEYS_FILE", "REGISTRY_ENTRIES_FILE", "RECEIPT_KEY_SEED_FILE"} {
		t.Setenv(name, "")
	}
	t.Setenv("RECEIPT_KEY_KMS_CIPHERTEXT", "%%%")
	t.Setenv("MAX_OPERATIONS_PER_DID", "many")
	c.refused("REGISTRY_NETWORK", "status")

	r := c.ok("freeze", "--reason", "forged signature seen on did:dimo:abc")
	assert.Contains(t, r.stdout, "Frozen")
	assert.Contains(t, r.stdout, at(headSeq(t, pod)), "a wrong database shows")
	_, err := write(pod, 2)
	assert.ErrorIs(t, err, store.ErrClassicalFrozen)
	f, err := pod.Freeze(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "forged signature seen on did:dimo:abc", f.Reason)
	assert.WithinDuration(t, time.Now(), f.At, time.Minute)

	// A second call finds the first one's time and reason, and keeps them.
	r = c.ok("freeze", "--reason", "again")
	assert.Contains(t, r.stdout, "forged signature seen on did:dimo:abc")
	again, err := pod.Freeze(context.Background())
	require.NoError(t, err)
	assert.Equal(t, f, again)

	r = c.ok("unfreeze")
	assert.Contains(t, r.stdout, "forged signature seen on did:dimo:abc")
	mustWrite(t, pod, 2)
	assert.Contains(t, c.ok("unfreeze").stdout, "not frozen")

	for _, args := range [][]string{{"freeze"}, {"freeze", "--reason", " "}, {"freeze", "forged"}, {"unfreeze", "now"}} {
		r := c.run(args...)
		assert.Equal(t, 2, r.code, args)
		assert.NotEmpty(t, r.stderr)
	}
	f, err = pod.Freeze(context.Background())
	require.NoError(t, err)
	assert.Nil(t, f)

	t.Setenv("UPSTREAM_URL", "http://directory.example")
	assert.Contains(t, c.ok("freeze", "--reason", "x").stderr, "WARNING", "a freeze on a mirror stops nothing")
	t.Setenv("UPSTREAM_URL", "")
	t.Setenv("DATABASE_URL", "")
	c.refused("DATABASE_URL", "freeze", "--reason", "x")
	c.database()
	c.refused("no registry", "freeze", "--reason", "x")
}

type noOutput struct{}

func (noOutput) Write([]byte) (int, error) { return 0, errors.New("nobody reads this") }

// Whoever is told that the freeze failed goes on looking for another way to stop
// the registry. So once it is set, nothing that goes wrong afterwards says so.
func TestAFreezeThatIsSetSaysSo(t *testing.T) {
	c := newCLI(t)
	dsn := c.database()
	c.ok("apply")
	pod := c.pod(dsn, c.path("receipt.seed"))
	frozen := func() bool {
		t.Helper()
		f, err := pod.Freeze(context.Background())
		require.NoError(t, err)
		return f != nil
	}
	// How long the log is cannot be read.
	conn, err := pgx.Connect(context.Background(), dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	_, err = conn.Exec(context.Background(), "ALTER TABLE operations RENAME COLUMN seq TO lost")
	require.NoError(t, err)
	r := c.ok("freeze", "--reason", "forged")
	assert.True(t, frozen())
	assert.Contains(t, r.stdout, "Frozen.")
	assert.NotContains(t, r.stdout, "ends at seq")
	assert.Contains(t, r.stderr, "not known how long the log")
	r = c.ok("freeze", "--reason", "again")
	assert.Contains(t, r.stdout, "frozen already")
	r = c.ok("unfreeze")
	assert.False(t, frozen())
	assert.Contains(t, r.stdout, "Lifted")

	// Its output goes nowhere.
	var errOut bytes.Buffer
	tool := &registryTool{stdin: strings.NewReader(""), stdout: noOutput{}, stderr: &errOut, now: time.Now}
	assert.Equal(t, 0, tool.run(context.Background(), []string{"freeze", "--reason", "forged"}))
	assert.True(t, frozen())
	assert.Contains(t, errOut.String(), "Frozen.")

	// A freeze that was not set does not say that it was.
	c.ok("unfreeze")
	_, err = conn.Exec(context.Background(), "ALTER TABLE registry_freeze ADD CHECK (reason <> 'forged')")
	require.NoError(t, err)
	c.refused("may not be frozen, run this again", "freeze", "--reason", "forged")
	assert.False(t, frozen())
}

// NewPostgresStore does not open this database under these root keys. The freeze
// does not ask.
func TestFreezeWithStalePins(t *testing.T) {
	c := newCLI(t)
	dsn := c.database()
	c.ok("apply")
	pod := c.pod(dsn, c.path("receipt.seed"))
	t.Setenv("REGISTRY_ROOT_KEYS_FILE", "")
	t.Setenv("REGISTRY_ROOT_KEYS", rootPins(t, seeded(t, mldsa.MLDSA87(), 1)))
	c.refused("do not fit", "apply")

	c.ok("freeze", "--reason", "forged")
	_, err := write(pod, 1)
	assert.ErrorIs(t, err, store.ErrClassicalFrozen)
	// status still shows what it can, and says that it is not all.
	r := c.run("status")
	assert.Equal(t, 1, r.code)
	assert.Contains(t, r.stderr, "do not fit")
	assert.Contains(t, r.stdout, "forged")
	assert.Regexp(t, `1 +1 +20.*receiptKey`, r.stdout)
	c.ok("unfreeze")
	mustWrite(t, pod, 1)
}

func TestStatus(t *testing.T) {
	c := newCLI(t)
	c.refused("DATABASE_URL", "status")
	dsn := c.database()
	c.refused("no registry", "status")
	c.ok("apply")
	k1 := *c.entries()[0].Entry.Key
	pod1 := c.pod(dsn, c.path("receipt.seed"))
	mustWrite(t, pod1, 1)
	next, seed := c.newReceiptKey(0x22)
	c.list(c.ok(c.signArgs("--kind", "receiptKey", "--key", next)...).stdout)

	r := c.ok("status")
	assert.Regexp(t, `network +local`, r.stdout)
	assert.Regexp(t, `log ends at +seq 2`, r.stdout)
	assert.Regexp(t, `pqSunset +none`, r.stdout)
	assert.Regexp(t, `freeze +none`, r.stdout)
	assert.Contains(t, r.stdout, "entry 2 is listed and not stored")
	c.ok("apply")
	last := mustWrite(t, c.pod(dsn, c.path("receipt.seed")), 2)
	pod2 := c.pod(dsn, seed)
	head := mustWrite(t, pod2, 3)

	r = c.ok("status")
	assert.Contains(t, r.stdout, "takes writes")
	assert.Contains(t, r.stdout, c.entries()[1].Entry.Hash(), "the hashAtToN of a pin")
	assert.Regexp(t, signui.Fingerprint(k1)+` +entry 1 +in force +`+strconv.FormatInt(last, 10)+`\b`, r.stdout, "the lastSeq of a retire")
	assert.Regexp(t, signui.Fingerprint(next)+` +entry 2 +in force +`+strconv.FormatInt(head, 10)+`\b`, r.stdout)
	assert.Regexp(t, `this process signs with +`+signui.Fingerprint(next), r.stdout)
	assert.Contains(t, r.stdout, signui.Fingerprint(c.entries()[0].Sigs[0].Root))

	assert.Regexp(t, `CHECKPOINT KEY +AUTHORIZED BY +VALIDITY\nnone\n`, r.stdout)

	c.list(c.ok(c.signArgs("--kind", "receiptKey", "--key", k1, "--last-seq", strconv.FormatInt(last, 10))...).stdout)
	c.list(c.ok(c.signArgs("--kind", "pqSunset", "--value", future)...).stdout)
	old, checkpoint := seeded(t, mldsa.MLDSA65(), 0x31).DIDKey(), seeded(t, mldsa.MLDSA65(), 0x32).DIDKey()
	for _, args := range [][]string{{"--key", old}, {"--key", old, "--last-seq", "6"}, {"--key", checkpoint}} {
		c.list(c.ok(c.signArgs(append([]string{"--kind", "checkpointKey"}, args...)...)...).stdout)
	}
	c.ok("apply")
	c.ok("freeze", "--reason", "drill")
	r = c.ok("status")
	assert.Regexp(t, signui.Fingerprint(old)+` +entry 5 +valid up to seq 6\n`+signui.Fingerprint(checkpoint)+` +entry 7 +in force\n`, r.stdout)
	assert.Regexp(t, signui.Fingerprint(k1)+` +entry 1 +valid up to seq `+strconv.FormatInt(last, 10), r.stdout)
	assert.Regexp(t, `pqSunset +`+future, r.stdout)
	assert.Regexp(t, `freeze +since .*drill`, r.stdout)

	// On a pod that is still on the retired key.
	t.Setenv("RECEIPT_KEY_SEED_FILE", c.path("receipt.seed"))
	assert.Contains(t, c.ok("status").stdout, "not in force")
	// Whoever only looks has no list and no receipt key.
	t.Setenv("RECEIPT_KEY_SEED_FILE", "")
	t.Setenv("REGISTRY_ENTRIES_FILE", "")
	c.ok("status")
	// A list that lost an entry.
	c.writeEntries(c.entries()[:2])
	t.Setenv("REGISTRY_ENTRIES_FILE", c.path("entries.json"))
	assert.Contains(t, c.ok("status").stdout, "the database holds entry 3")
}

// Whoever is on call runs status to find an entry that nobody made as they should. No rule
// has looked at one that somebody wrote into the database, so any field can be missing.
func TestStatusShowsAnEntryThatLacksAField(t *testing.T) {
	c := newCLI(t)
	dsn := c.database()
	c.ok("apply")
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(ctx) }()
	_, err = conn.Exec(ctx, `INSERT INTO registry_entries (seq, n, entry, created_at, receipt, receipt_key_n) VALUES (2, 2, '{}', now(), '', 1)`)
	require.NoError(t, err)

	key := seeded(t, mldsa.MLDSA65(), 0x41).DIDKey()
	lacks := func(kind, field string, null bool) string {
		t.Helper()
		e := map[string]any{"n": 2, "network": "local", "prev": c.entries()[0].Entry.Hash(), "kind": kind, "value": future, "key": key, "lastSeq": 1}
		signed := map[string]any{"entry": e, "sigs": []any{map[string]any{"root": key, "sig": "AAAA"}}}
		of := e
		if _, ok := e[field]; !ok {
			of = signed
		}
		if delete(of, field); null {
			of[field] = nil
		}
		raw, err := json.Marshal(signed)
		require.NoError(t, err)
		_, err = conn.Exec(ctx, `UPDATE registry_entries SET entry = $1 WHERE seq = 2`, string(raw))
		require.NoError(t, err)
		r := c.run("status")
		assert.Equal(t, 1, r.code)
		assert.Contains(t, r.stderr, "do not fit")
		assert.NotContains(t, r.stdout, signui.Fingerprint(""), "no key is no key with a fingerprint")
		row := regexp.MustCompile(`(?m)^\d+ +2 +20\S+Z .*$`).FindString(r.stdout)
		require.NotEmpty(t, row, r.stdout)
		assert.Contains(t, r.stdout, "RECEIPT KEY", "all of it is there")
		return row
	}
	shown := signui.Fingerprint(key)
	for kind, says := range map[string]map[string]string{
		did.KindSunset:          {"": "sunset " + future, "value": "sunset none"},
		did.KindReceiptKey:      {"": "retires " + shown + " at seq 1", "key": "retires no key at seq 1", "lastSeq": "authorizes " + shown},
		did.KindCheckpointKey:   {"": "retires " + shown + " at seq 1", "key": "retires no key at seq 1", "lastSeq": "authorizes " + shown},
		did.KindRootKey:         {"": "retires " + shown + " at seq 1", "key": "retires no key at seq 1", "lastSeq": "authorizes " + shown},
		did.KindReceiptRecovery: {"": "retires every receipt key at seq 1, authorizes " + shown, "key": "at seq 1, authorizes no key", "lastSeq": "retires every receipt key at no seq, authorizes " + shown},
		"other":                 {"": "unknown kind"},
	} {
		for _, field := range []string{"n", "network", "prev", "kind", "value", "key", "lastSeq", "entry", "sigs"} {
			want, ok := says[field]
			switch {
			case field == "kind" || field == "entry":
				want = "unknown kind"
			case !ok:
				want = says[""]
			}
			for _, null := range []bool{false, true} {
				assert.Contains(t, lacks(kind, field, null), want, "%s without %s, null: %v", kind, field, null)
			}
		}
	}
}

// Whoever sets a freeze, or edits the list of entries, chooses a text that somebody else
// reads on a terminal.
func TestRegistryShowsNothingRaw(t *testing.T) {
	c := newCLI(t)
	dsn := c.database()
	c.ok("apply")
	shown := func(r result) {
		t.Helper()
		for _, text := range []string{r.stdout, r.stderr} {
			signuitest.Printable(t, text)
			assert.NotRegexp(t, `(?m)^\s*FORGED`, text)
		}
		assert.Contains(t, r.stdout+r.stderr, "FORGED")
	}
	c.ok("freeze", "--reason", signuitest.Hostile)
	shown(c.ok("freeze", "--reason", "again"))
	shown(c.ok("status"))
	shown(c.ok("unfreeze"))

	// No rule has looked at the entry when this is asked.
	odd := c.entries()
	last := headSeq(t, c.pod(dsn, c.path("receipt.seed"))) + 5
	for _, kind := range []string{signuitest.Hostile, signuitest.Flood} {
		e := odd[0]
		e.Entry.N, e.Entry.Kind, e.Entry.LastSeq = 2, kind, &last
		c.writeEntries(append(slices.Clone(odd), e))
		r := c.refused("--yes", "apply", "--after-restore")
		signuitest.Check(t, r.stderr)
		signuitest.Check(t, c.refused("was not stored", "apply", "--after-restore", "--yes").stderr)
	}
	// Nor at what somebody has put into the database.
	conn, err := pgx.Connect(context.Background(), dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.Background()) }()
	for _, field := range []string{"kind", "network"} {
		kind, err := json.Marshal(signuitest.Hostile)
		require.NoError(t, err)
		_, err = conn.Exec(context.Background(), `UPDATE registry_entries SET entry = jsonb_set(entry::jsonb, $1, $2::jsonb)::text`, "{entry,"+field+"}", string(kind))
		require.NoError(t, err)
		c.writeEntries(odd)
		r := c.run("status")
		assert.Equal(t, 1, r.code)
		shown(r)
	}
}
