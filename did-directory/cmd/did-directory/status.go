package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"text/tabwriter"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
)

// freeze is the on-call stop. It asks for the database and nothing else, because
// it has to work while the rest of the settings may be what is wrong.
func (t *registryTool) freeze(ctx context.Context, args []string) error {
	fs, settings := t.flags("freeze", "--reason <text>\n\n"+
		"Makes every pod on the registry's database refuse classical signatures from the next write on.\n"+
		"Post-quantum writes and registry entries go on. It needs DATABASE_URL and no other setting.\n"+
		"registry unfreeze lifts it.\n")
	reason := fs.String("reason", "", "why, for whoever finds the registry frozen")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*reason) == "" {
		return usageError(`--reason is required: did-directory registry freeze --reason "<why>"`)
	}
	return t.withFreeze(ctx, *settings, func(ctx context.Context, in *store.Inspector, was *store.Freeze) (string, error) {
		if was != nil {
			return fmt.Sprintf("The registry was frozen already, %s\nThat freeze stays as it is.\n", describeFreeze(was)), nil
		}
		f := &store.Freeze{At: t.now(), Reason: *reason}
		if err := in.SetFreeze(ctx, f); err != nil {
			return "", fmt.Errorf("the registry may not be frozen, run this again: %w", err)
		}
		return "Frozen. Every pod on this database refuses classical signatures from the next write on (ErrClassicalFrozen, 503).\n" +
			"Check that /health of the registry says \"classicalFrozen\": true. To lift it: registry unfreeze\n", nil
	})
}

func (t *registryTool) unfreeze(ctx context.Context, args []string) error {
	fs, settings := t.flags("unfreeze", "\n\nLifts the freeze that registry freeze has set. It needs DATABASE_URL and no other setting.\n")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	return t.withFreeze(ctx, *settings, func(ctx context.Context, in *store.Inspector, was *store.Freeze) (string, error) {
		if was == nil {
			return "The registry is not frozen: nothing to do\n", nil
		}
		if err := in.SetFreeze(ctx, nil); err != nil {
			return "", fmt.Errorf("the registry may still be frozen, run this again: %w", err)
		}
		return fmt.Sprintf("Lifted the freeze that was set %s\nThe registry takes classical signatures again, unless a sunset has passed.\n", describeFreeze(was)), nil
	})
}

func describeFreeze(f *store.Freeze) string {
	return f.At.UTC().Format(timeLayout) + ": " + signui.Plain(f.Reason)
}

// withFreeze opens the database and runs change on it with the freeze that is set,
// nil for none. It prints what change returns, and how long the log is, by which a
// person notices a database that is not the registry's.
//
// Once change is through, the command has done what it was asked for and exits with
// 0. Whoever is told that a freeze failed looks for another way to stop the registry.
func (t *registryTool) withFreeze(ctx context.Context, settings string, change func(context.Context, *store.Inspector, *store.Freeze) (string, error)) error {
	url, err := config.DatabaseURL(settings)
	if err != nil {
		return err
	}
	// Only for a warning, so what is wrong with the settings does not matter here.
	if cfg, err := config.Read(settings); err == nil && cfg.UpstreamURL != "" {
		t.note("WARNING: UPSTREAM_URL is set, so this is a mirror's database, and a freeze in it stops nothing.\n"+
			"Run this in a pod of the central registry, %s.\n", cfg.UpstreamURL)
	}
	ctx, cancel := context.WithTimeout(ctx, databaseTimeout)
	defer cancel()
	in, err := store.Inspect(ctx, url)
	if err != nil {
		return fmt.Errorf("DATABASE_URL: %w", err)
	}
	defer in.Close()
	was, err := in.Freeze(ctx)
	if err != nil {
		return err
	}
	done, err := change(ctx, in, was)
	if err != nil {
		return err
	}
	if err := t.say("%s", done); err != nil {
		t.note("%s", done)
	}
	// After the change, which does not wait for it.
	if head, err := in.HeadSeq(ctx); err != nil {
		t.note("That is done. It is not known how long the log of this database is: %v\n", err)
	} else {
		_ = t.say("The log of this database ends at seq %d\n", head)
	}
	return nil
}

// status shows what the registry's database holds, what is in force, and what this
// process would do with it.
func (t *registryTool) status(ctx context.Context, args []string) error {
	fs, settings := t.flags("status", "\n\nShows what the registry's database holds and what is in force. It changes nothing. It needs\n"+
		"DATABASE_URL, REGISTRY_NETWORK and REGISTRY_ROOT_KEYS (or _FILE). With REGISTRY_ENTRIES_FILE and the\n"+
		"receipt key it also says whether a pod with these settings takes writes.\n")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := config.Read(*settings)
	if err != nil {
		return err
	}
	if err := cfg.LoadRoots(); err != nil {
		return err
	}
	if cfg.DatabaseURL == "" {
		return errors.New("DATABASE_URL is required: the registry's database")
	}
	// What is wrong with this process's own settings does not hide the database.
	var problems []error
	var signs string
	if cfg.UpstreamURL == "" {
		if cfg.RegistryEntriesFile != "" {
			if err := cfg.LoadEntries(); err != nil {
				problems = append(problems, err)
			}
		}
		if key, err := t.receiptKeyOf(ctx, cfg); err != nil {
			problems = append(problems, err)
		} else if key != nil {
			signs = key.DIDKey()
		}
	}
	ctx, cancel := context.WithTimeout(ctx, databaseTimeout)
	defer cancel()
	v, err := look(ctx, cfg, store.Options{Network: cfg.RegistryNetwork, RootPins: cfg.RootPins, Required: cfg.RegistryEntries})
	if err != nil {
		return err
	}
	if v.Unfit != nil {
		problems = append(problems, v.Unfit)
	}

	// Each part has columns of its own. The first write that fails is reported.
	w := tabwriter.NewWriter(t.stdout, 0, 0, 2, ' ', 0)
	row := func(cells ...string) {
		for i := range cells { // An entry that breaks the rules is shown too.
			cells[i] = signui.Plain(cells[i])
		}
		_, _ = fmt.Fprintln(w, strings.Join(cells, "\t"))
	}
	var failed error
	part := func(cells ...string) {
		failed = errors.Join(failed, w.Flush(), t.say("\n"))
		row(cells...)
	}
	row("network", cfg.RegistryNetwork)
	row("log ends at", fmt.Sprintf("seq %d", v.Head))
	row("database clock", v.Clock.Format(timeLayout))
	sunset := "not known: the entries do not fit the root keys and the network set here"
	if v.State != nil {
		sunset = orNone(deref(v.State.SunsetValue()))
	}
	row("pqSunset", sunset)
	if v.Freeze == nil {
		row("freeze", "none")
	} else {
		row("freeze", "since "+describeFreeze(v.Freeze))
	}
	if cfg.UpstreamURL != "" {
		row("this process", "is a mirror of "+cfg.UpstreamURL)
	} else if v.State != nil {
		row("entries", compareList(cfg, v.State))
		row("this process signs with", describeSigner(signs, v.State))
		row("this process", describeWrites(cfg, v, signs))
	}

	part("ENTRY", "SEQ", "CREATED AT", "KIND", "HASH", "WHAT IT DOES")
	for _, rec := range v.Entries {
		e := &rec.Entry.Entry
		row(fmt.Sprint(e.N), fmt.Sprint(rec.Seq), did.FormatCreatedAt(rec.CreatedAt), e.Kind, e.Hash(), summary(e))
	}
	part("RECEIPT KEY", "AUTHORIZED BY", "VALIDITY", "LAST SEQ IT SIGNED")
	if v.State != nil {
		keys := func(kind string) (found bool) {
			for _, k := range v.State.Keys() {
				if k.Kind != kind {
					continue
				}
				found = true
				cells := []string{signui.Fingerprint(k.Key), fmt.Sprintf("entry %d", k.N), "in force"}
				if k.LastSeq != nil {
					cells[2] = fmt.Sprintf("valid up to seq %d", *k.LastSeq)
				}
				if kind == did.KindReceiptKey { // A checkpoint key signs no record.
					cells = append(cells, fmt.Sprint(v.Signed[k.N]))
				}
				row(cells...)
			}
			return found
		}
		keys(did.KindReceiptKey)
		part("CHECKPOINT KEY", "AUTHORIZED BY", "VALIDITY")
		if !keys(did.KindCheckpointKey) {
			row("none")
		}
		part(fmt.Sprintf("ROOT KEYS THAT MAY SIGN ENTRY %d", v.State.N()+1))
		for _, root := range v.State.Roots() {
			row(signui.Fingerprint(root))
		}
	} else {
		for _, rec := range v.Entries {
			if signed, ok := v.Signed[rec.Entry.Entry.N]; ok {
				row(keyName(rec.Entry.Entry.Key), fmt.Sprintf("entry %d", rec.Entry.Entry.N), "not known", fmt.Sprint(signed))
			}
		}
	}
	if err := errors.Join(failed, w.Flush()); err != nil {
		return err
	}
	return errors.Join(problems...)
}

// compareList says how this process's list and the entries of the database differ.
func compareList(cfg *config.Settings, state *did.RegistryState) string {
	if cfg.RegistryEntriesFile == "" {
		return fmt.Sprintf("%d stored; not compared with a list, as REGISTRY_ENTRIES_FILE is not set", state.N())
	}
	switch pending, err := missing(state, cfg.RegistryEntries); {
	case err != nil:
		return err.Error()
	case len(pending) > 0:
		return fmt.Sprintf("%d stored; entry %d is listed and not stored: run registry apply", state.N(), pending[0].Entry.N)
	default:
		return fmt.Sprintf("%d stored, the same as in the list", state.N())
	}
}

func describeSigner(key string, state *did.RegistryState) string {
	if key == "" {
		return "no receipt key"
	}
	// A key is valid at every seq that is still to come, or at none.
	if n, ok := state.ReceiptKeyN(key, math.MaxInt64); ok {
		return fmt.Sprintf("%s, which entry %d authorized", signui.Fingerprint(key), n)
	}
	return signui.Fingerprint(key) + ", which is not in force"
}

// describeWrites says whether a pod with cfg's settings writes to v.
func describeWrites(cfg *config.Settings, v *store.View, key string) string {
	_, inForce := v.State.ReceiptKeyN(key, math.MaxInt64)
	switch {
	case v.Gate != nil:
		return "takes no writes: " + v.Gate.Error()
	case key == "":
		return "takes no writes: no receipt key is set"
	case !inForce:
		return "takes no writes: " + store.ErrReceiptKeyNotInForce.Error()
	case v.Freeze != nil:
		return "takes writes, but none with a classical signature: it is frozen"
	default:
		return "takes writes"
	}
}

// summary is what an entry does, in a line without the state it did it to. No rule may
// have looked at the entry, so any field of it can be missing.
func summary(e *did.RegistryEntry) string {
	key, seq := keyName(e.Key), "no seq"
	if e.LastSeq != nil {
		seq = fmt.Sprintf("seq %d", *e.LastSeq)
	}
	switch e.Kind {
	case did.KindSunset:
		return "sunset " + orNone(deref(e.Value))
	case did.KindReceiptRecovery:
		return fmt.Sprintf("retires every receipt key at %s, authorizes %s", seq, key)
	case did.KindReceiptKey, did.KindCheckpointKey, did.KindRootKey:
		if e.LastSeq != nil {
			return fmt.Sprintf("retires %s at %s", key, seq)
		}
		return "authorizes " + key
	default:
		return "unknown kind"
	}
}

// keyName is the fingerprint of a key that an entry names. One that is not there has none.
func keyName(key *string) string {
	if deref(key) == "" {
		return "no key"
	}
	return signui.Fingerprint(*key)
}
