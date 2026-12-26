package main

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// The files of a registry that init makes.
const (
	root1File   = "root-1.seed"
	root2File   = "root-2.seed"
	receiptFile = "receipt.seed"
	rootsFile   = "roots.json"
	entriesFile = "entries.json"
)

// init makes a registry that is not DIMO's: its keys, and entry 1.
func (t *registryTool) init(ctx context.Context, args []string) error {
	fs, _ := t.flags("init", "--network <name> --dir <directory> [--if-missing]\n\n"+
		"Makes two root keys, a receipt key and the first entry of a local or test registry:\n"+
		strings.Join([]string{root1File, root2File, receiptFile, rootsFile, entriesFile}, ", ")+". It never writes over a file.\n")
	network := fs.String("network", "", "the name of the network; prod is refused")
	dir := fs.String("dir", "", "the directory to write to, made if it is missing")
	ifMissing := fs.Bool("if-missing", false, "do nothing if the directory holds a whole registry of that network already")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *network == "" || *dir == "" {
		return usageError("--network and --dir are required")
	}
	if err := did.ValidateNetwork(*network); err != nil {
		return err
	}
	if *network == did.NetworkProd {
		return errors.New("prod is refused: its keys are made in KMS, and never lie in a file")
	}

	var there, gone []string
	for _, name := range []string{root1File, root2File, receiptFile, rootsFile, entriesFile} {
		if _, err := os.Lstat(filepath.Join(*dir, name)); err == nil {
			there = append(there, name)
		} else if errors.Is(err, os.ErrNotExist) {
			gone = append(gone, name)
		} else {
			return err
		}
	}
	switch {
	case len(there) == 0:
		return t.makeRegistry(ctx, *network, *dir)
	case !*ifMissing:
		return fmt.Errorf("%s holds %s already, and nothing is written over: give another directory", *dir, strings.Join(there, ", "))
	case len(gone) > 0:
		return fmt.Errorf("%s holds a part of a registry: %s, but not %s. Remove what is there, and the registry's database with it, to start again",
			*dir, strings.Join(there, ", "), strings.Join(gone, ", "))
	}
	if err := checkRegistry(*network, *dir); err != nil {
		return fmt.Errorf("%s holds no whole registry of the network %s: %w", *dir, *network, err)
	}
	return t.say("%s holds a registry of the network %s: nothing to do\n", *dir, *network)
}

// say writes what a command has to report to stdout.
func (t *registryTool) say(format string, args ...any) error {
	_, err := fmt.Fprintf(t.stdout, format, args...)
	return err
}

// makeRegistry makes the files in dir, all of them or none.
func (t *registryTool) makeRegistry(ctx context.Context, network, dir string) (err error) {
	var root1, root2, receipt [mldsa.PrivateKeySize]byte
	for _, seed := range [][]byte{root1[:], root2[:], receipt[:]} {
		_, _ = rand.Read(seed) // It never fails.
	}
	var roots [2]didkey.Signer
	for i, seed := range [][]byte{root1[:], root2[:]} {
		if roots[i], err = rootKey(seed); err != nil {
			return err
		}
	}
	key, err := config.ReceiptKeyFromSeed(receipt[:])
	if err != nil {
		return err
	}
	receiptKey := key.DIDKey()
	first, err := did.SignEntry(ctx, did.RegistryEntry{N: 1, Network: network, Kind: did.KindReceiptKey, Key: &receiptKey}, roots[0])
	if err != nil {
		return err
	}
	pins, err := json.MarshalIndent([]did.RootPin{{Key: roots[0].DIDKey(), FromN: 1}, {Key: roots[1].DIDKey(), FromN: 1}}, "", "  ")
	if err != nil {
		return err
	}
	entries, err := json.MarshalIndent([]did.SignedEntry{*first}, "", "  ")
	if err != nil {
		return err
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var made []string
	defer func() {
		if err != nil {
			for _, path := range made {
				_ = os.Remove(path)
			}
		}
	}()
	for _, f := range []struct {
		name    string
		content string
		mode    os.FileMode
	}{
		{root1File, hex.EncodeToString(root1[:]), 0o600},
		{root2File, hex.EncodeToString(root2[:]), 0o600},
		{receiptFile, hex.EncodeToString(receipt[:]), 0o600},
		{rootsFile, string(pins), 0o644},
		{entriesFile, string(entries), 0o644},
	} {
		path := filepath.Join(dir, f.name)
		if err := writeNew(path, f.content+"\n", f.mode); err != nil {
			return err
		}
		made = append(made, path)
	}
	return t.say(`Made a registry of the network %s in %s

  %-13s secret: root key %s
  %-13s secret: root key %s
  %-13s secret: receipt key %s, for RECEIPT_KEY_SEED_FILE
  %-13s both root keys, for REGISTRY_ROOT_KEYS_FILE
  %-13s entry 1, which authorizes the receipt key, for REGISTRY_ENTRIES_FILE
`, network, dir, root1File, signui.Fingerprint(roots[0].DIDKey()), root2File, signui.Fingerprint(roots[1].DIDKey()),
		receiptFile, signui.Fingerprint(receiptKey), rootsFile, entriesFile)
}

// writeNew writes a file that must not be there yet.
func writeNew(path, content string, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	return errors.Join(err, f.Close())
}

// checkRegistry checks that the files in dir are of one registry of that network.
// Its list may have grown since init made it.
func checkRegistry(network, dir string) error {
	cfg := &config.Settings{RegistryNetwork: network, RegistryRootKeysFile: filepath.Join(dir, rootsFile),
		RegistryEntriesFile: filepath.Join(dir, entriesFile), ReceiptKeySeedFile: filepath.Join(dir, receiptFile)}
	for _, load := range []func() error{cfg.LoadRoots, cfg.LoadEntries, cfg.LoadReceiptKey} {
		if err := load(); err != nil {
			return err
		}
	}
	log, err := foldList(network, cfg.RootPins, cfg.RegistryEntries)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(log.before.Keys(), func(k did.KeyStatus) bool {
		return k.Kind == did.KindReceiptKey && k.Key == cfg.ReceiptKey.DIDKey()
	}) {
		return fmt.Errorf("no entry authorizes the key in %s", receiptFile)
	}
	return nil
}

// rootFromSeed reads the root key whose seed the file at path holds in hex.
func rootFromSeed(path string) (didkey.Signer, error) {
	seed, err := config.ReadSeed(path)
	if err != nil {
		return nil, err
	}
	return rootKey(seed)
}

func rootKey(seed []byte) (didkey.Signer, error) {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, errors.New("not an ML-DSA-87 seed")
	}
	return didkey.NewMLDSASigner(key)
}
