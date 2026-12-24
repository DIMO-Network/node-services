package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/kmssigner"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
)

const registryUsage = `usage: did-directory registry <command> [flags]

  status     show what the registry's database holds and what is in force
  freeze     refuse every classical signature from now on (on call; needs only DATABASE_URL)
  unfreeze   lift the freeze
  apply      store the listed entries that the database does not hold
  sign       sign a registry entry with a root key, and print it as JSON
  key        print the did:key of a root key, or of this process's receipt key
  init       make the keys and the first entry of a local or test registry

did-directory registry <command> -h lists a command's flags. It exits with 0 when
it did what it was asked, 1 when it refused or failed, 2 when the command line is
wrong.
`

// Exit codes of the registry commands.
const (
	exitOK      = 0
	exitRefused = 1
	exitUsage   = 2
)

// kmsAPI is what the commands ask of KMS.
type kmsAPI interface {
	kmssigner.API
	decrypter
}

// registryTool runs `did-directory registry`. Where stdout is for another program
// (sign, key), everything that a person has to read goes to stderr. Questions and
// warnings always do.
type registryTool struct {
	stdin          io.Reader
	terminal       bool // whether a person types on stdin
	stdout, stderr io.Writer
	now            func() time.Time
	kms            func(ctx context.Context, region string) (kmsAPI, error)
}

func newRegistryTool() *registryTool {
	// Not a pipe and not a file. /dev/null passes for a terminal and then gives no
	// answer, which is a no.
	info, err := os.Stdin.Stat()
	return &registryTool{
		stdin: os.Stdin, terminal: err == nil && info.Mode()&os.ModeCharDevice != 0,
		stdout: os.Stdout, stderr: os.Stderr, now: time.Now,
		kms: func(ctx context.Context, region string) (kmsAPI, error) { return awsKMS(ctx, region) },
	}
}

// usageError is a command line that cannot be run. An empty one was explained
// already.
type usageError string

func (e usageError) Error() string { return string(e) }

// run runs the command that args begin with and returns the exit code.
func (t *registryTool) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		t.note(registryUsage)
		return exitUsage
	}
	var command func(context.Context, []string) error
	switch args[0] {
	case "status":
		command = t.status
	case "freeze":
		command = t.freeze
	case "unfreeze":
		command = t.unfreeze
	case "apply":
		command = t.apply
	case "sign":
		command = t.sign
	case "key":
		command = t.key
	case "init":
		command = t.init
	case "help", "-h", "-help", "--help":
		t.note(registryUsage)
		return exitOK
	default:
		t.note("unknown command %q\n\n%s", args[0], registryUsage)
		return exitUsage
	}
	err := command(ctx, args[1:])
	var usage usageError
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.As(err, &usage):
		if usage != "" {
			t.note("registry %s: %s\n", args[0], usage)
		}
		return exitUsage
	default:
		t.note("registry %s: %v\n", args[0], err)
		return exitRefused
	}
}

// note writes to stderr. If that is gone, nobody can be told.
func (t *registryTool) note(format string, args ...any) {
	_, _ = fmt.Fprintf(t.stderr, format, args...)
}

// flags is a command's flag set with the one flag they all have. usage is the line
// that -h shows above the flags.
func (t *registryTool) flags(name, usage string) (fs *flag.FlagSet, settings *string) {
	fs = flag.NewFlagSet("registry "+name, flag.ContinueOnError)
	fs.SetOutput(t.stderr)
	fs.Usage = func() {
		t.note("usage: did-directory registry %s %s\n", name, usage)
		fs.PrintDefaults()
	}
	return fs, fs.String("settings", defaultSettings(), "path to the settings file; environment variables override it")
}

// defaultSettings is the file that the image's command line names, where there is
// one: whoever runs a command in a pod gets the settings of the server there.
func defaultSettings() string {
	const inImage = "/config/settings.yaml"
	if _, err := os.Stat(inImage); err == nil {
		return inImage
	}
	return "settings.yaml"
}

// parse parses a command's flags, and returns those that args set.
func parse(fs *flag.FlagSet, args []string) (map[string]bool, error) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, err
		}
		return nil, usageError("") // The flag set has said what is wrong.
	}
	if fs.NArg() > 0 {
		return nil, usageError(fmt.Sprintf("unexpected argument %q: every value goes with a flag", fs.Arg(0)))
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	return set, nil
}

// confirm has a person agree to what stands on stderr. yes is the --yes flag,
// which stands for the answer where there is no terminal. A pipe does not: what it
// sends may have been meant for something else.
func (t *registryTool) confirm(yes bool, question string) error {
	if yes {
		return nil
	}
	if !t.terminal {
		return errors.New("not confirmed, and nothing was done: run it on a terminal, or read the above and add --yes")
	}
	t.note("%s Type yes to go on: ", question)
	answer, err := bufio.NewReader(t.stdin).ReadString('\n')
	if err != nil {
		t.note("\n") // Nobody pressed return.
	}
	switch strings.TrimSpace(answer) {
	case "yes":
		return nil
	case "":
		return errors.New("not confirmed, and nothing was done: where nobody can answer, read the above and add --yes")
	default:
		return errors.New("not confirmed, and nothing was done")
	}
}

// fingerprint names a key in what a person reads and compares: the first 80 bits
// of the SHA-256 of its did:key, which is thousands of characters long.
func fingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	h := hex.EncodeToString(sum[:10])
	return strings.Join([]string{h[:4], h[4:8], h[8:12], h[12:16], h[16:]}, "-")
}

// describeKey is a key's fingerprint, its algorithm, and enough of the did:key to
// find it in a file.
func describeKey(key string) string {
	alg := "no valid key"
	if pub, err := didkey.Decode(key); err == nil {
		alg = pub.Algorithm()
	}
	short := key
	if len(key) > 40 {
		short = key[:16] + "..." + key[len(key)-12:]
	}
	return fmt.Sprintf("%s  (%s, %s)", fingerprint(key), alg, short)
}

// rootSigner opens the root key that --kms-key or --seed-file names.
func (t *registryTool) rootSigner(ctx context.Context, kmsKey, seedFile string) (didkey.Signer, error) {
	var root didkey.Signer
	var err error
	if kmsKey != "" {
		// An ARN names its region. The caller's own may be another, and KMS then
		// answers as if there were no such key.
		region := ""
		if a, err := arn.Parse(kmsKey); err == nil {
			region = a.Region
		}
		api, err := t.kms(ctx, region)
		if err != nil {
			return nil, err
		}
		if root, err = kmssigner.New(ctx, api, kmsKey); err != nil {
			return nil, err
		}
	} else if root, err = rootFromSeed(seedFile); err != nil {
		return nil, fmt.Errorf("--seed-file: %w", err)
	}
	if root.Algorithm() != didkey.AlgMLDSA87 {
		return nil, fmt.Errorf("a root key is %s, this one is %s", didkey.AlgMLDSA87, root.Algorithm())
	}
	return root, nil
}

// key prints the did:key that a pin or an entry needs, of a key whose private half
// nobody can look at.
func (t *registryTool) key(ctx context.Context, args []string) error {
	fs, settings := t.flags("key", "[--kms-key <arn> | --seed-file <path>]\n\n"+
		"Prints a did:key to stdout: of the root key that a flag names or, without a flag, of\n"+
		"the receipt key that the settings name (RECEIPT_KEY_KMS_CIPHERTEXT, RECEIPT_KEY_SEED_FILE).\n")
	kmsKey := fs.String("kms-key", "", "a root key in AWS KMS: its ARN")
	seedFile := fs.String("seed-file", "", "a root key of a test network: a file with its seed in hex")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	what, key := "root key", didkey.Signer(nil)
	var err error
	switch {
	case *kmsKey != "" && *seedFile != "":
		return usageError("--kms-key and --seed-file name two keys: give one")
	case *kmsKey != "" || *seedFile != "":
		if key, err = t.rootSigner(ctx, *kmsKey, *seedFile); err != nil {
			return err
		}
	default:
		what = "receipt key"
		cfg, err := config.Read(*settings)
		if err != nil {
			return err
		}
		if key, err = t.receiptKeyOf(ctx, cfg); err != nil {
			return err
		}
		if key == nil {
			return errors.New("no key is named: give --kms-key or --seed-file, or set RECEIPT_KEY_KMS_CIPHERTEXT or RECEIPT_KEY_SEED_FILE")
		}
	}
	t.note("%s, %s, fingerprint %s\n", what, key.Algorithm(), fingerprint(key.DIDKey()))
	_, err = fmt.Fprintln(t.stdout, key.DIDKey())
	return err
}

// receiptKeyOf returns the receipt key that cfg names, nil if it names none.
func (t *registryTool) receiptKeyOf(ctx context.Context, cfg *config.Settings) (didkey.Signer, error) {
	if err := cfg.LoadReceiptKey(); err != nil {
		return nil, err
	}
	return receiptKey(ctx, cfg, func(ctx context.Context) (decrypter, error) { return t.kms(ctx, "") })
}

// missing returns the entries of list that a store at state does not hold yet. It
// fails, and names the entry, unless list is the store's entries and what follows
// them: the list is append-only.
func missing(state *did.RegistryState, list []did.SignedEntry) ([]did.SignedEntry, error) {
	for i := range list {
		e := &list[i].Entry
		if e.N != int64(i)+1 {
			return nil, fmt.Errorf("the list has entry %d in place %d: it must hold every entry from 1 on, in order", e.N, i+1)
		}
		if h, ok := state.HashAt(e.N); ok && h != e.Hash() {
			return nil, fmt.Errorf("entry %d of the list is not the one the database holds: their hashes are %s and %s", e.N, e.Hash(), h)
		}
	}
	if n := int64(len(list)); state.N() > n {
		return nil, fmt.Errorf("the database holds entry %d, and the list ends at %d: it was taken out of the list, the list is an old one, or somebody else applied it", n+1, n)
	}
	return list[state.N():], nil
}
