package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// timeLayout is the form of a time in an entry and on the command line.
const timeLayout = "2006-01-02T15:04:05Z"

// signFlags are the flags of sign. set names those that were given.
type signFlags struct {
	entries, kind, value, key, at, cosign string
	kmsKey, seedFile                      string
	lastSeq, headSeq                      int64
	clear, yes                            bool
	set                                   map[string]bool
}

const signUsage = `--entries <file> --kind <kind> [flags] (--kms-key <arn> | --seed-file <path>)
       did-directory registry sign --entries <file> --cosign <signed.json> (--kms-key <arn> | --seed-file <path>)

Signs the registry entry that follows the last one in the file, and prints it to
stdout as JSON. What it says and what it changes goes to stderr, and it asks before
it signs. It needs REGISTRY_NETWORK and REGISTRY_ROOT_KEYS (or _FILE). With DATABASE_URL
it judges the entry against the registry's database, without it as far as the file
goes.

  pqSunset          --value <YYYY-MM-DDTHH:MM:SSZ> or --clear
  receiptKey        --key <did:key> to authorize it, and --last-seq <N> to retire it
  checkpointKey     the same
  rootKey           the same; takes two roots
  receiptRecovery   --key <did:key>, and --head-seq <N> without DATABASE_URL; takes two roots

`

// check returns what is wrong with the flags as a command line.
func (f *signFlags) check() error {
	refuse := func(names []string, why string) error {
		for _, name := range names {
			if f.set[name] {
				return usageError("--" + name + " " + why)
			}
		}
		return nil
	}
	if f.entries == "" {
		return usageError("--entries is required: the file with the registry's signed entries")
	}
	if (f.kmsKey == "") == (f.seedFile == "") {
		return usageError("the root key is required: --kms-key or --seed-file, one of the two")
	}
	if f.set["cosign"] {
		return refuse([]string{"kind", "value", "clear", "key", "last-seq", "head-seq", "at"}, "does not go with --cosign: the entry is signed as it is")
	}
	switch f.kind {
	case did.KindSunset:
		if f.set["value"] == f.clear {
			return usageError("a pqSunset takes --value, or --clear, one of the two")
		}
		return refuse([]string{"key", "last-seq", "head-seq"}, "does not go with a pqSunset")
	case did.KindReceiptRecovery:
		if err := refuse([]string{"value", "clear", "last-seq", "at"}, "does not go with a receiptRecovery: "+
			"it says when it was signed and where the log ended then, and a mistake in either would weaken it unnoticed"); err != nil {
			return err
		}
	case did.KindReceiptKey, did.KindCheckpointKey, did.KindRootKey:
		if err := refuse([]string{"value", "clear", "head-seq"}, "does not go with a "+f.kind); err != nil {
			return err
		}
	case "":
		return usageError("--kind is required: pqSunset, receiptKey, checkpointKey, rootKey or receiptRecovery")
	default:
		return usageError(fmt.Sprintf("there is no kind %q: it is pqSunset, receiptKey, checkpointKey, rootKey or receiptRecovery", f.kind))
	}
	if f.key == "" {
		return usageError("a " + f.kind + " takes --key, a did:key")
	}
	return nil
}

// sign signs the next entry of a registry, or adds the second signature to one.
func (t *registryTool) sign(ctx context.Context, args []string) error {
	fs, settings := t.flags("sign", signUsage)
	var f signFlags
	fs.StringVar(&f.entries, "entries", "", "the file with the registry's signed entries, a JSON list")
	fs.StringVar(&f.kind, "kind", "", "what the entry is about")
	fs.StringVar(&f.value, "value", "", "the sunset to set")
	fs.BoolVar(&f.clear, "clear", false, "clear the sunset")
	fs.StringVar(&f.key, "key", "", "the did:key to authorize or retire")
	fs.Int64Var(&f.lastSeq, "last-seq", 0, "retire the key: the last seq it is valid for (registry status shows it)")
	fs.Int64Var(&f.headSeq, "head-seq", 0, "the end of the log, from registry status, for a receiptRecovery without DATABASE_URL")
	fs.StringVar(&f.at, "at", "", "judge the entry as one that is applied at this time, not now; the entry does not hold it")
	fs.StringVar(&f.cosign, "cosign", "", "a file with an entry that one root signed: add the second signature")
	fs.StringVar(&f.kmsKey, "kms-key", "", "the root key in AWS KMS: its ARN")
	fs.StringVar(&f.seedFile, "seed-file", "", "the root key of a test network: a file with its seed in hex; refused on prod")
	fs.BoolVar(&f.yes, "yes", false, "sign without asking")
	var err error
	if f.set, err = parse(fs, args); err != nil {
		return err
	}
	if err := f.check(); err != nil {
		return err
	}
	cfg, err := config.Read(*settings)
	if err != nil {
		return err
	}
	if err := cfg.LoadRoots(); err != nil {
		return err
	}
	if f.seedFile != "" && cfg.RegistryNetwork == did.NetworkProd {
		return errors.New("--seed-file is refused on the network prod: its root keys never leave KMS, use --kms-key")
	}
	listed, err := config.ReadEntries(f.entries)
	if err != nil {
		return fmt.Errorf("--entries: %w", signui.Outside(err))
	}

	log, err := t.readLog(ctx, cfg, listed)
	if err != nil {
		return err
	}
	entry, err := f.entry(log)
	if err != nil {
		return err
	}
	if err := log.judge(&entry.Entry, f.at); err != nil {
		return err
	}
	if err := log.before.VerifyRootSigs(entry); err != nil {
		return err
	}
	root, err := t.rootSigner(ctx, f.kmsKey, f.seedFile)
	if err != nil {
		return err
	}
	if !slices.Contains(log.before.Roots(), root.DIDKey()) {
		return fmt.Errorf("the key %s is no root in force at entry %d", signui.DescribeKey(root.DIDKey()), entry.Entry.N)
	}
	if slices.ContainsFunc(entry.Sigs, func(s did.RootSig) bool { return s.Root == root.DIDKey() }) {
		return errors.New("this root signed it already: the second signature is by the other one")
	}

	t.show(cfg.RegistryNetwork, f.entries, log, entry, root)
	if err := t.confirm(f.yes, fmt.Sprintf("Sign entry %d with this root?", entry.Entry.N)); err != nil {
		return err
	}
	signed, err := did.SignEntry(ctx, entry.Entry, root)
	if err != nil {
		return signui.Outside(err)
	}
	signed.Sigs = append(entry.Sigs, signed.Sigs...)
	if len(signed.Sigs) == did.SignaturesNeeded(entry.Entry.Kind) {
		// All of the rules, as the registry will run them.
		if _, err := log.before.Next(signed, log.seq, log.at, log.held(&entry.Entry)); err != nil {
			return fmt.Errorf("the entry just signed does not pass: %w", err)
		}
		t.note("Signed. Append it to the list of entries.\n")
	} else {
		t.note("Signed by one root of the two it takes. The holder of the other one adds a signature to this output:\n" +
			"registry sign --entries <file> --cosign <this output> --kms-key <arn>\n")
	}
	out, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(t.stdout, "%s\n", out)
	return err
}

// entry returns the entry to sign: a new one, or the one that a root has signed.
func (f *signFlags) entry(log *signedLog) (*did.SignedEntry, error) {
	if f.cosign != "" {
		return readHalfSigned(f.cosign)
	}
	e := did.RegistryEntry{N: log.before.N() + 1, Network: log.network, Prev: log.before.Hash(), Kind: f.kind}
	if f.key != "" {
		e.Key = &f.key
	}
	if f.set["value"] {
		e.Value = &f.value
	}
	if f.set["last-seq"] {
		e.LastSeq = &f.lastSeq
	}
	if f.kind != did.KindReceiptRecovery {
		return &did.SignedEntry{Entry: e}, nil
	}

	// Its own body says when it was signed and where the log ended, because its
	// receipt is by the very key that it adds. So both are read, not typed.
	switch {
	case log.view != nil && f.set["head-seq"]:
		return nil, usageError("--head-seq does not go with DATABASE_URL: the database says where the log ends")
	case log.view != nil && len(log.pending) > 0:
		return nil, fmt.Errorf("the database does not hold entry %d of the list, and a receiptRecovery says where the log ends: "+
			"apply the entries first, or take out of the list those that this one replaces", log.pending[0])
	case log.view != nil:
		e.LastSeq = &log.view.Head
	case !f.set["head-seq"]:
		return nil, errors.New("a receiptRecovery says where the log ends: set DATABASE_URL, or give --head-seq as registry status shows it")
	default:
		e.LastSeq = &f.headSeq
		log.head = max(log.head, f.headSeq)
	}
	signedAt := log.at.Truncate(time.Second).Format(timeLayout)
	e.Value = &signedAt
	return &did.SignedEntry{Entry: e}, nil
}

// readHalfSigned reads an entry that takes two signatures and has one.
func readHalfSigned(path string) (*did.SignedEntry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--cosign: %w", signui.Outside(err))
	}
	// Decoded as the list with this one entry, which is as strict as it gets.
	list, err := did.DecodeSignedEntries(slices.Concat([]byte("["), data, []byte("]")))
	if err != nil || len(list) != 1 {
		return nil, fmt.Errorf("--cosign: %s does not hold one signed entry: %v", signui.Name(path), signui.Outside(err))
	}
	e := &list[0]
	if did.SignaturesNeeded(e.Entry.Kind) != 2 {
		return nil, fmt.Errorf("a %s takes one signature, and the entry has it", signui.Name(e.Entry.Kind))
	}
	if len(e.Sigs) != 1 {
		return nil, fmt.Errorf("the entry has %d signatures: --cosign adds the second one", len(e.Sigs))
	}
	return e, nil
}

// signedLog is a registry's log as far as sign knows it, up to where the new
// entry goes.
type signedLog struct {
	network string
	view    *store.View        // the database, nil without one
	listed  []did.SignedEntry  // the entries that the operator's file holds
	pending []int64            // the numbers of those that the database does not hold
	before  *did.RegistryState // after the last listed entry
	after   *did.RegistryState // after the new one, once judge has passed it
	head    int64              // the highest seq before the new entry, as far as is known
	seq     int64              // the new entry's, likewise
	now     time.Time          // the later one of this process's clock and the database's
	at      time.Time          // when the new entry is applied at the earliest
}

// readLog brings the state up to the end of the list. What the database holds is
// judged at its real place and time.
//
// The new entry comes after that, and not before now. Of this process's clock and
// the database's, now is the later one: a receiptRecovery that is dated too early is
// weaker than the roots mean it to be, while one that is dated too late only has to
// wait.
func (t *registryTool) readLog(ctx context.Context, cfg *config.Settings, listed []did.SignedEntry) (*signedLog, error) {
	now := t.now().UTC().Truncate(time.Microsecond)
	if cfg.DatabaseURL == "" {
		l, err := foldList(cfg.RegistryNetwork, cfg.RootPins, listed)
		if err != nil {
			return nil, err
		}
		l.now, l.at = now, later(l.at, now)
		return l, nil
	}
	v, err := look(ctx, cfg, store.Options{Network: cfg.RegistryNetwork, RootPins: cfg.RootPins})
	if err != nil {
		return nil, err
	}
	if v.Unfit != nil {
		return nil, v.Unfit
	}
	pending, err := missing(v.State, listed)
	if err != nil {
		return nil, err
	}
	now = later(now, v.Clock)
	l := &signedLog{network: cfg.RegistryNetwork, view: v, listed: listed, before: v.State, head: v.Head, now: now, at: now}
	if n := len(v.Entries); n > 0 {
		l.at = later(l.at, v.Entries[n-1].CreatedAt.Add(time.Microsecond))
	}
	for _, e := range pending {
		l.pending = append(l.pending, e.Entry.N)
	}
	return l, l.follow(pending)
}

// foldList judges a list on its own, without the database that holds its entries.
func foldList(network string, pins []did.RootPin, listed []did.SignedEntry) (*signedLog, error) {
	state, err := did.NewRegistryState(network, pins)
	if err != nil {
		return nil, err
	}
	if _, err := missing(state, listed); err != nil {
		return nil, err
	}
	l := &signedLog{network: network, listed: listed, before: state, at: time.Unix(0, 0).UTC()}
	return l, l.follow(listed)
}

// follow puts entries after l.before, each at the first place and time that it can
// have. No rule that passed an entry at its real place, which is later, fails it
// there. So a list that a registry has applied is never refused.
func (l *signedLog) follow(entries []did.SignedEntry) error {
	for i := range entries {
		e := &entries[i].Entry
		seq := l.head + 1
		if e.LastSeq != nil {
			seq = max(seq, *e.LastSeq+1)
		}
		if signedAt, ok := recoveryDate(e); ok {
			l.at = later(l.at, signedAt)
		}
		next, err := l.before.Next(&entries[i], seq, l.at, l.held(e))
		if err != nil {
			return fmt.Errorf("entry %d of the list: %w", e.N, err)
		}
		l.before, l.head, l.at = next, seq, l.at.Add(time.Microsecond)
	}
	return nil
}

// recoveryDate is when a receiptRecovery says that it was signed, not ok for any
// other entry. It cannot be applied before that.
func recoveryDate(e *did.RegistryEntry) (signedAt time.Time, ok bool) {
	if e.Kind != did.KindReceiptRecovery || e.Value == nil {
		return time.Time{}, false
	}
	signedAt, err := time.Parse(timeLayout, *e.Value)
	return signedAt, err == nil
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// held is what e's rules ask of the records before it, as far as is known.
func (l *signedLog) held(e *did.RegistryEntry) did.Held {
	held := did.Held{Head: l.head}
	if l.view != nil && e.Key != nil {
		if n, ok := l.before.ReceiptKeyN(*e.Key, l.head+1); ok {
			held.SignedByKey = l.view.Signed[n]
		}
	}
	return held
}

// judge runs every rule on e but the one about its signatures. at is the --at
// flag.
func (l *signedLog) judge(e *did.RegistryEntry, at string) error {
	if at != "" {
		t, err := time.Parse(timeLayout, at)
		if err != nil {
			return usageError("--at takes a time of the form YYYY-MM-DDTHH:MM:SSZ")
		}
		if t.Before(l.at) {
			return usageError("--at is before " + l.at.Format(timeLayout) + ", and the entry cannot be applied before that")
		}
		l.at = t
	}
	if signedAt, ok := recoveryDate(e); ok {
		l.at = later(l.at, signedAt)
	}
	l.seq = l.head + 1
	if l.view == nil && e.LastSeq != nil {
		// Where the log ends is not known, but it reaches this seq if the flag is right.
		l.seq = max(l.seq, *e.LastSeq+1)
	}
	var err error
	l.after, err = l.before.Preview(e, l.seq, l.at, l.held(e))
	return err
}

// show writes what a person has to know before signing entry with root.
func (t *registryTool) show(network, file string, log *signedLog, entry *did.SignedEntry, root didkey.Signer) {
	e := &entry.Entry
	t.note("Registry of the network %s. %s ends at entry %d\n", network, signui.Name(file), len(log.listed))
	if log.view != nil {
		t.note("Judged against the database, whose log ends at seq %d\n", log.view.Head)
	}
	t.note("\nentry %d\n", e.N)
	t.row("kind", "%s: %s", signui.Name(e.Kind), describeChange(e, log.before))
	t.row("prev", "%s", signui.Name(orNone(e.Prev)))
	t.row("value", "%s", signui.Name(orNone(deref(e.Value))))
	if e.Key == nil {
		t.row("key", "none")
	} else {
		t.row("key", "%s", signui.DescribeKey(*e.Key))
	}
	if e.LastSeq == nil {
		t.row("lastSeq", "none")
	} else {
		t.row("lastSeq", "%d", *e.LastSeq)
	}
	for _, s := range entry.Sigs {
		t.row("signed by", "root %s", signui.DescribeKey(s.Root))
	}
	t.row("signs now", "root %s", signui.DescribeKey(root.DIDKey()))

	before, after := inForce(log.before), inForce(log.after)
	t.note("\nIn force before it\n")
	for _, l := range before {
		t.note("  %-16s %s\n", l.what, l.value)
	}
	t.note("In force after it (* changes)\n")
	for i, l := range after {
		mark := " "
		if l != before[i] {
			mark = "*"
		}
		t.note("%s %-16s %s\n", mark, l.what, l.value)
	}
	t.note("\n")
	for _, w := range log.warnings(entry) {
		t.note("%s\n", w)
	}
}

func (t *registryTool) row(name, format string, args ...any) {
	t.note("  %-10s %s\n", name, fmt.Sprintf(format, args...))
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// describeChange says in words what e does to s.
func describeChange(e *did.RegistryEntry, s *did.RegistryState) string {
	name := map[string]string{did.KindReceiptKey: "receipt key", did.KindCheckpointKey: "checkpoint key", did.KindRootKey: "root key"}[e.Kind]
	switch old := s.SunsetValue(); {
	case e.Kind == did.KindReceiptRecovery:
		return "retires every receipt key for good, and authorizes a new one"
	case e.Kind != did.KindSunset && e.LastSeq == nil:
		return "authorizes a " + name + " for the records after this entry"
	case e.Kind == did.KindRootKey:
		return "retires a root key for good: it signs no entry after this one"
	case e.Kind != did.KindSunset:
		return fmt.Sprintf("retires a %s for good: it is valid up to seq %d", name, *e.LastSeq)
	case e.Value == nil:
		return "clears the sunset"
	case old == nil:
		return "sets a sunset"
	case *e.Value < *old: // One form, so text compares as time.
		return "moves the sunset to an earlier time"
	default:
		return "postpones the sunset"
	}
}

type inForceLine struct{ what, value string }

// inForce lists what is in force in s, always the same things in the same order.
func inForce(s *did.RegistryState) []inForceLine {
	list := func(keys []string) string {
		names := make([]string, 0, len(keys))
		for _, k := range keys {
			names = append(names, signui.Fingerprint(k))
		}
		return orNone(strings.Join(names, "  "))
	}
	keys := func(kind string) string {
		var out []string
		for _, k := range s.Keys() {
			if k.Kind == kind && k.LastSeq == nil {
				out = append(out, k.Key)
			}
		}
		return list(out)
	}
	return []inForceLine{
		{"pqSunset", orNone(deref(s.SunsetValue()))},
		{"receipt keys", keys(did.KindReceiptKey)},
		{"checkpoint keys", keys(did.KindCheckpointKey)},
		{"root keys", list(s.Roots())},
	}
}

const (
	// secondThoughts is the least time in which another entry can be signed,
	// committed and synced. A sunset that is nearer cannot be taken back.
	secondThoughts = 24 * time.Hour
	// cosignTime is how old a recovery may be before the second root is asked
	// whether its date is true.
	cosignTime = 5 * time.Minute
)

// warnings returns what a person could miss about the entry that judge passed.
func (l *signedLog) warnings(entry *did.SignedEntry) []string {
	var out []string
	e := &entry.Entry
	if e.Kind == did.KindSunset && e.Value != nil {
		switch left := l.after.Sunset().Sub(l.at); {
		case left <= 0:
			out = append(out, fmt.Sprintf("WARNING: this is permanent. %s has passed. Once the entry is applied, the registry refuses every\n"+
				"classical signature, and nothing can clear the sunset or postpone it: no entry, no restore, no promotion.", *e.Value))
		case left < secondThoughts:
			out = append(out, fmt.Sprintf("WARNING: this is as good as permanent. %s is less than 24 hours away: hardly time to sign another\n"+
				"entry, commit it and sync it. From then on the registry refuses every classical signature, and nothing can clear\n"+
				"the sunset or postpone it: no entry, no restore, no promotion.", *e.Value))
		default:
			out = append(out, fmt.Sprintf("NOTE: this sunset is permanent from %s on. Only an entry that is applied before then, and not\n"+
				"only signed, can clear it or postpone it.", *e.Value))
		}
	}
	if e.Kind == did.KindRootKey {
		out = append(out, fmt.Sprintf("WARNING: this changes who can sign entries. After it there are %d root keys. Each of them can set a sunset or\n"+
			"authorize a receipt key alone, and any two of them can change the roots again.", len(l.after.Roots())))
	}
	if e.Kind != did.KindReceiptRecovery && e.LastSeq != nil {
		final := "WARNING: this is final. A key that was retired can never be authorized again."
		if e.Kind == did.KindReceiptKey {
			final += " A pod that still signs with it\nanswers every write with a 503."
		}
		out = append(out, final)
	}
	if e.Kind != did.KindSunset && e.Kind != did.KindRootKey && slices.Contains(l.before.Roots(), *e.Key) {
		out = append(out, "WARNING: the key is a root key. A receipt or checkpoint key is held by a service: it must be a key of its own.")
	}
	if e.Kind == did.KindReceiptRecovery {
		out = append(out, fmt.Sprintf("WARNING: every pod of the registry must be stopped, and stay stopped until this entry is applied. One record\n"+
			"after seq %d makes it void. It says that it was signed at %s, and no mirror takes it as older than that.", *e.LastSeq, *e.Value))
		out = append(out, l.misdated(e)...)
	}
	if l.view == nil {
		out = append(out, "NOT CHECKED, because DATABASE_URL is not set:\n"+
			"  - that the database holds the listed entries and no other, and when they were applied\n"+unchecked(e)+
			"registry apply checks all of it, and refuses an entry that is wrong.")
	} else if len(l.pending) > 0 {
		out = append(out, fmt.Sprintf("NOTE: the database does not hold entry %d of the list yet. This one can only be applied after it.", l.pending[0]))
	}
	return out
}

// misdated warns of a recovery whose date is not now. Its receipt is by the key
// that it adds, so that date is all that keeps a thief of that key from moving it
// back in time, and whoever adds the second signature is the only one to check it.
func (l *signedLog) misdated(e *did.RegistryEntry) []string {
	signedAt, _ := recoveryDate(e)
	now := l.now.Truncate(time.Second)
	switch age := now.Sub(signedAt); {
	case age > cosignTime:
		return []string{fmt.Sprintf("WARNING: it is dated %s, which is %s before now (%s). A date that is too early is\n"+
			"dangerous: whoever gets hold of the new receipt key could show a mirror this entry, and forged records after it, as\n"+
			"being that old, from before a sunset for example. Sign only if the holder of the other root tells you that they\n"+
			"signed it then, and no sunset has passed since. Otherwise answer no, and have the entry made again.",
			*e.Value, age, now.Format(timeLayout))}
	case age < 0:
		return []string{fmt.Sprintf("WARNING: it is dated %s, which is %s after now (%s). The registry refuses it until then,\n"+
			"and has to stay stopped until then. One of two clocks is wrong, yours or the one it was made with. If it is the\n"+
			"other one, answer no, and have the entry made again.",
			*e.Value, -age, now.Format(timeLayout))}
	default:
		return nil
	}
}

// unchecked is what only the database could tell about e.
func unchecked(e *did.RegistryEntry) string {
	switch {
	case e.LastSeq == nil:
		return ""
	case e.Kind == did.KindReceiptKey:
		return fmt.Sprintf("  - that the log has reached seq %d, and that the key signed no record after it\n", *e.LastSeq)
	case e.Kind == did.KindReceiptRecovery:
		return fmt.Sprintf("  - that the log ends at seq %d\n", *e.LastSeq)
	default:
		return fmt.Sprintf("  - that the log has reached seq %d\n", *e.LastSeq)
	}
}

// look opens the database that cfg names and reads it as a process with opts would.
func look(ctx context.Context, cfg *config.Settings, opts store.Options) (*store.View, error) {
	in, err := store.Inspect(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("DATABASE_URL: %w", err)
	}
	defer in.Close()
	return in.Look(ctx, opts)
}
