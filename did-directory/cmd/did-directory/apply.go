package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/rs/zerolog"
)

// databaseTimeout bounds what a command does with the database in one go. A write
// waits for at most a few seconds behind others, so past this it is the database
// that does not answer, and whoever waits should know.
const databaseTimeout = 30 * time.Second

// apply stores the listed entries that the database does not hold, through the same
// checks as any write. It is what the deployment's Job runs, before the pods start.
func (t *registryTool) apply(ctx context.Context, args []string) error {
	fs, settings := t.flags("apply", "[--after-restore [--yes]]\n\n"+
		"Stores the entries of REGISTRY_ENTRIES_FILE that the registry's database does not hold, in\n"+
		"order. It needs the settings of a registry's pod: DATABASE_URL, REGISTRY_NETWORK,\n"+
		"REGISTRY_ROOT_KEYS (or _FILE), REGISTRY_ENTRIES_FILE and the receipt key.\n")
	afterRestore := fs.Bool("after-restore", false, "the database was restored from a backup and lost records: store an entry whose lastSeq\nis past the end of the log after that seq, and leave the seqs in between unused")
	yes := fs.Bool("yes", false, "with --after-restore: move the sequence without asking")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := config.Read(*settings)
	if err != nil {
		return err
	}
	if cfg.UpstreamURL != "" {
		return errors.New("this is a mirror (UPSTREAM_URL is set), and a mirror gets its entries from the registry: run it with the registry's settings")
	}
	if cfg.DatabaseURL == "" {
		return errors.New("DATABASE_URL is required: the registry's database")
	}
	for _, load := range []func() error{cfg.LoadRoots, cfg.LoadEntries} {
		if err := load(); err != nil {
			return err
		}
	}
	list := cfg.RegistryEntries
	if len(list) == 0 {
		return errors.New("the list of entries is empty: a registry takes no record before entry 1, which authorizes its receipt key")
	}
	key, err := t.receiptKeyOf(ctx, cfg)
	if err != nil {
		return err
	}
	if key == nil {
		return errors.New("a receipt key is required, since every entry has a receipt: set RECEIPT_KEY_KMS_CIPHERTEXT, or RECEIPT_KEY_SEED_FILE on a network other than prod")
	}

	opening, cancel := context.WithTimeout(ctx, databaseTimeout)
	defer cancel()
	st, err := store.NewPostgresStore(opening, cfg.DatabaseURL,
		store.Options{Network: cfg.RegistryNetwork, RootPins: cfg.RootPins, ReceiptKey: key, Required: list}, zerolog.New(t.stderr))
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	state, err := st.Registry(opening)
	if err != nil {
		return err
	}
	head, err := st.HeadSeq(opening)
	if err != nil {
		return err
	}
	pending, err := missing(state, list)
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		if err := t.say("The database holds every entry of the list (%d): nothing to apply\n", len(list)); err != nil {
			return err
		}
	}
	// Asked before anything is stored, so a no leaves the database as it is.
	if *afterRestore && t.showJumps(pending, head) {
		if err := t.confirm(*yes, "If this database was not restored from a backup, a lastSeq is wrong: answer no, and sign that entry again.\nMove the sequence?"); err != nil {
			return err
		}
	}

	for i := range pending {
		e := &pending[i].Entry
		rec, err := applyEntry(ctx, st, pending[i], *afterRestore)
		if errors.Is(err, store.ErrEntryHeld) { // Another run was faster.
			continue
		}
		if err != nil {
			return fmt.Errorf("entry %d (%s) was not stored: %w%s", e.N, signui.Name(e.Kind), err, signui.Fill(t.hint(ctx, st, e, key.DIDKey(), err, *afterRestore)))
		}
		if err := t.say("entry %d (%s) stored at seq %d, createdAt %s\n", e.N, signui.Name(e.Kind), rec.Seq, did.FormatCreatedAt(rec.CreatedAt)); err != nil {
			return err
		}
	}

	ctx, cancel = context.WithTimeout(ctx, databaseTimeout)
	defer cancel()
	if err := st.WriteReady(ctx); err != nil {
		return fmt.Errorf("every entry of the list is stored, but a pod with these settings would take no writes: %w (this process signs with %s)",
			err, signui.Fingerprint(key.DIDKey()))
	}
	return nil
}

func applyEntry(ctx context.Context, st store.Store, e did.SignedEntry, afterRestore bool) (*store.EntryRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, databaseTimeout)
	defer cancel()
	return st.ApplyEntry(ctx, e, afterRestore)
}

// showJumps says how far each of the entries would move the sequence of a log that
// ends at head, and reports whether any does.
func (t *registryTool) showJumps(entries []did.SignedEntry, head int64) bool {
	jumps := false
	for i := range entries {
		e := &entries[i].Entry
		if e.LastSeq != nil && *e.LastSeq > head {
			t.tell("entry %d (%s) was signed for a log that had reached seq %d,\n"+
				"and this one ends at seq %d. The sequence moves from seq %d to seq %d,\n"+
				"which skips %d, and the entry goes to seq %d.\n",
				e.N, signui.Name(e.Kind), *e.LastSeq, head, head, *e.LastSeq, *e.LastSeq-head, *e.LastSeq+1)
			jumps = true
			head = *e.LastSeq
		}
		head++
	}
	return jumps
}

// hint says what to do about an entry that was refused, "" where the reason says it.
func (t *registryTool) hint(ctx context.Context, st store.Store, e *did.RegistryEntry, receiptKey string, refused error, afterRestore bool) string {
	ctx, cancel := context.WithTimeout(ctx, databaseTimeout)
	defer cancel()
	state, err := st.Registry(ctx)
	if err != nil {
		return ""
	}
	head, err := st.HeadSeq(ctx)
	if err != nil {
		return ""
	}
	switch {
	case errors.Is(refused, store.ErrReceiptKeyNotInForce):
		return fmt.Sprintf("\nThis process signs with the receipt key %s. The receipt of entry %d must be by %s: run registry apply with that key.",
			signui.Fingerprint(receiptKey), e.N, strings.Join(receiptKeysFor(e, state), " or "))
	case errors.Is(refused, did.ErrSunsetChange):
		return "\nNothing can undo a sunset that has passed. Take this entry out of the list, and sign those after it again."
	case !errors.Is(refused, did.ErrRegistryEntry) || e.LastSeq == nil:
		return ""
	case *e.LastSeq > head && !afterRestore:
		return fmt.Sprintf("\nIt was signed for a log that had reached seq %d, and this one ends at seq %d. If the database was restored from a backup and "+
			"lost records, run registry apply --after-restore. If it was not, the lastSeq is wrong: sign the entry again.", *e.LastSeq, head)
	case e.Kind == did.KindReceiptRecovery && *e.LastSeq < head:
		return "\nA record was stored after this recovery was signed, and made it void. Stop every pod of the registry, sign a receiptRecovery " +
			"again with a new key, and destroy the key of this one."
	case e.Kind == did.KindReceiptKey:
		return "\nIf a pod has stored a record with that key since the entry was signed: once no pod signs with it any more, sign the entry again " +
			"with the last seq that registry status shows for the key."
	}
	return ""
}

// receiptKeysFor are the fingerprints of the keys that may sign the receipt of e,
// the entry after state.
func receiptKeysFor(e *did.RegistryEntry, state *did.RegistryState) []string {
	if e.SelfReceipted() {
		return []string{signui.Fingerprint(*e.Key)}
	}
	var out []string
	for _, k := range state.Keys() {
		if k.Kind == did.KindReceiptKey && k.LastSeq == nil && (e.Key == nil || *e.Key != k.Key) {
			out = append(out, signui.Fingerprint(k.Key))
		}
	}
	return out
}
