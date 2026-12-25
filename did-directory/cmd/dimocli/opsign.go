package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/awskms"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/kmssigner"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
)

// signTool runs `dimocli op` and `dimocli pq`. What a person has to read goes to
// stderr, warnings and questions always, and stdout has what is for another program.
type signTool struct {
	prompt         signui.Prompt
	stdout, stderr io.Writer
	outTerminal    bool // whether a person reads stdout
	now            func() time.Time
	kms            func(ctx context.Context, region string) (kmssigner.API, error)
}

func newSignTool() *signTool {
	info, err := os.Stdout.Stat()
	return &signTool{prompt: signui.Stdin(os.Stderr), stdout: os.Stdout, stderr: os.Stderr,
		outTerminal: err == nil && info.Mode()&os.ModeCharDevice != 0, now: time.Now,
		kms: func(ctx context.Context, region string) (kmssigner.API, error) { return awskms.Client(ctx, region) }}
}

// errBadFlags is a command line that the flag package has refused and explained.
var errBadFlags = errors.New("bad flags")

// exitWith ends dimocli if err is one: with 2 for bad flags, as every command does, and
// with what fatal gives otherwise.
func exitWith(err error) {
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errBadFlags):
		os.Exit(2)
	default:
		quit(err, errorText(err))
	}
}

// errorText is how an error of these commands is shown. What it has from outside is
// escaped already, and the breaks that are left in it are its own.
func errorText(err error) string { return signui.Wrap(fmt.Sprintf("Error: %v\n", err)) }

// note writes to stderr, for a person. If that is gone, nobody can be told.
func (t *signTool) note(format string, args ...any) {
	_, _ = io.WriteString(t.stderr, signui.Wrap(fmt.Sprintf(format, args...)))
}

// help writes a text without anything from outside in it.
func (t *signTool) help(text string) { _, _ = io.WriteString(t.stderr, text) }

// say writes to stdout what a command has done, for a person. Where a program reads it, no
// line is broken: the name of a file would come apart.
func (t *signTool) say(format string, args ...any) error {
	text := fmt.Sprintf(format, args...)
	if t.outTerminal {
		text = signui.Wrap(text)
	}
	_, err := io.WriteString(t.stdout, text)
	return err
}

// give writes to stdout what is for another program, in one line whatever its length.
func (t *signTool) give(text string) error {
	_, err := io.WriteString(t.stdout, text+"\n")
	return err
}

// flags is a command's flag set. usage is what -h shows above the flags.
func (t *signTool) flags(name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(t.stderr)
	fs.Usage = func() {
		t.help("Usage: dimocli " + name + " " + usage + "\n")
		fs.PrintDefaults()
	}
	return fs
}

// parseOne parses a command's flags and its one argument, which may stand before them
// or after. what names the argument.
func parseOne(fs *flag.FlagSet, args []string, what string) (string, error) {
	var found []string
	for {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			return "", err
		} else if err != nil {
			return "", errBadFlags
		}
		if fs.NArg() == 0 {
			break
		}
		found, args = append(found, fs.Arg(0)), fs.Args()[1:]
	}
	if len(found) != 1 {
		return "", fmt.Errorf("%s takes %s, and nothing else without a flag: %d given", fs.Name(), what, len(found))
	}
	return found[0], nil
}

func (t *signTool) directory(server string) *client.Client {
	c := client.New(server)
	c.SetVerbose(isVerbose())
	return c
}

// propose prepares op, an operation on d, for the key signer. It sets what the signature
// covers besides what the caller chose, so that what is shown is what is signed, and
// runs the registry's own rules.
func (t *signTool) propose(ctx context.Context, view *registryView, d string, op *did.UnsignedOperation, signer string, alg string, openings []control.Opening) (*proposal, error) {
	final := *op
	final.Alg = alg
	if final.AlsoKnownAs == nil {
		final.AlsoKnownAs = []string{} // As operation.Sign writes it.
	}
	p := &proposal{view: view, did: d, whose: d, op: &final, signer: signer}
	if err := view.preview(ctx, d, p.op, signer, t.now()); err != nil {
		if errors.Is(err, did.ErrNoKeyForAlg) || errors.Is(err, did.ErrBadSignature) {
			return nil, notYours(ctx, p, err)
		}
		return nil, err
	}

	var err error
	if p.head, err = view.head(ctx, d); err != nil {
		return nil, err
	}
	if r := final.ControlReveal; r != nil {
		openings = append(slices.Clone(openings), control.Opening{Controller: r.Controller, Era: r.Era, Salt: r.Salt})
	}
	if p.after, err = view.controllerOf(ctx, final.ControlCommitment, openings); err != nil {
		return nil, err
	}
	if p.head == nil || !p.head.Operation.IsControlled() {
		return p, nil
	}
	if p.before, err = view.controllerOf(ctx, p.head.Operation.ControlCommitment, openings); err != nil {
		return nil, err
	}
	eras, err := view.eras(ctx, d)
	if err != nil {
		return nil, err
	}
	if cur := eras.Current(); cur != nil && !view.partial {
		p.era, p.eraOK = cur.Number, true
	}
	return p, nil
}

// notYours says which keys can sign p's operation, when the signer's is none of them, as
// err says.
func notYours(ctx context.Context, p *proposal, err error) error {
	head, _, _, headErr := p.view.Head(ctx, p.did)
	if headErr != nil {
		return err
	}
	able, _, ableErr := did.AuthorizedKeys(ctx, p.view, head, p.op.Signed(p.op.Alg, ""))
	if ableErr != nil {
		return err
	}
	return explained{fmt.Sprintf("this key can't sign this operation:\n  %s\nIt takes one of these:%s",
		signui.DescribeKey(p.signer), listed(able, signui.DescribeKey)), err}
}

// show writes the operation and what it does to stderr.
func (t *signTool) show(p *proposal) error {
	text, err := p.describe(t.now())
	if err != nil {
		return err
	}
	t.note("%s", text)
	return nil
}

// sign signs what was shown, and nothing else, and runs the registry's rules on the
// result.
func (t *signTool) sign(ctx context.Context, p *proposal, signer opSigner) (*did.Operation, error) {
	shown, err := p.op.Signed(p.op.Alg, "").SigningBytes()
	if err != nil {
		return nil, err
	}
	op, err := operation.Sign(ctx, signer, p.op)
	if err != nil {
		return nil, signui.Outside(err)
	}
	signed, err := op.SigningBytes()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(shown, signed) || signer.DIDKey() != p.signer {
		return nil, errors.New("what was signed is not what was shown: the signature is thrown away")
	}
	if err := p.view.check(ctx, p.did, op, t.now()); err != nil {
		return nil, fmt.Errorf("the operation just signed does not pass: %w", err)
	}
	return op, nil
}

func runOp(args []string) { exitWith(newSignTool().op(context.Background(), args)) }

func (t *signTool) op(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "sign" {
		return errors.New("dimocli op has one command: op sign (-h lists its flags)")
	}
	return t.opSign(ctx, args[1:])
}

const opSignUsage = `(--kms-key <arn> | --key-file <file>) [--did <did>] [flags] <op.json>

Shows what an operation on a DID does, in words, asks, and signs exactly that with your
own key. DIMO hands you operations to sign, never a hash: a hash shows nothing of what
it stands for, and this command makes it from the operation it has shown.

The signed operation goes to --out, or to stdout if that is no terminal. Nothing is
submitted.
`

// maxOpFile bounds the file with an operation. The registry takes no body longer than
// this.
const maxOpFile = 4 * did.MaxOperationBytes

// opSign is how a customer signs an operation with a key that DIMO does not hold.
func (t *signTool) opSign(ctx context.Context, args []string) error {
	fs := t.flags("op sign", opSignUsage)
	server := fs.String("server", defaultServer(), "directory server URL")
	didFlag := fs.String("did", "", "the DID that the operation is about. An operation does not say so itself, unless it makes the DID")
	key := bindSignerFlags(fs, "the key that signs")
	offline := fs.String("offline-head", "", "do not ask the registry, and take the operation in this file as the one that <op.json> follows")
	openingFile := fs.String("opening-file", "", "the opening of a car's control commitment, to show who controls the car (default: dimocli's own record)")
	out := fs.String("out", "", "write the signed operation to this new file, 0600, and not to stdout")
	yes := fs.Bool("yes", false, "sign without asking")
	path, err := parseOne(fs, args, "one file with an operation")
	if err != nil {
		return err
	}
	if err := key.check(); err != nil {
		return err
	}
	if *didFlag != "" && !did.CanExist(*didFlag) {
		return fmt.Errorf("--did: %s is no did:dimo DID", signui.Quote(*didFlag))
	}
	switch {
	case *out != "":
		if err := checkNoFile(*out); err != nil {
			return fmt.Errorf("--out: %w", err)
		}
	case t.outTerminal:
		// It holds texts whose writer could have made them look like dimocli's own rows.
		return errors.New("the signed operation is for a program, so it doesn't go to a terminal: write it to a file with --out")
	}
	op, err := readOperation(path)
	if err != nil {
		return err
	}

	signer, err := t.open(ctx, key)
	if err != nil {
		return err
	}
	view, d, err := t.subject(ctx, *server, *didFlag, *offline, op, signer)
	if err != nil {
		return err
	}
	openings, err := openingsFor(cmp.Or(*didFlag, d), *openingFile)
	if err != nil {
		return err
	}
	if *openingFile != "" {
		// The file may open the commitment that the car gets, and dimocli's own record the one
		// that it has. The record tells whether the controller changes, and nothing is lost
		// without it but that: a warning is then given that need not be.
		if own, err := openingsFor(cmp.Or(*didFlag, d), ""); err == nil {
			openings = append(openings, own...)
		}
	}
	if (op.PQReveal != nil || op.ControlReveal != nil) && op.Prev != nil {
		// The rules would say so too, but not which of the reasons it is.
		if err := view.sunset.open(t.now()); err != nil {
			return err
		}
	}
	p, err := t.propose(ctx, view, d, op.ToUnsigned(), signer.DIDKey(), signer.Algorithm(), openings)
	if err != nil {
		return err
	}
	if *openingFile != "" && !p.fits(openings[0]) {
		return fmt.Errorf("--opening-file: the opening in %s fits neither the control commitment that the car has nor the one it gets", signui.Name(*openingFile))
	}
	if p.from = *offline; view.partial {
		p.whose = "not known: the file of --offline-head does not say whose" + indent + "  operation it is"
		if *didFlag != "" {
			p.whose = *didFlag + ", as you say:" + indent + "  the file of --offline-head does not tell"
		}
	}
	if op.Alg != "" && op.Alg != signer.Algorithm() {
		p.notes = append(p.notes, paragraph("NOTE: the key that signs is an "+signer.Algorithm()+" one, so the operation will name that algorithm. "+
			"In the file it is", signui.Quote(op.Alg)))
	}
	if err := t.show(p); err != nil {
		return err
	}
	if err := t.prompt.Confirm(*yes, "Sign this operation?"); err != nil {
		return err
	}
	signed, err := t.sign(ctx, p, signer)
	if err != nil {
		return err
	}
	text, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	text = signui.JSON(text)
	if *out == "" {
		t.note("Signed. Nothing was submitted.\n")
		return t.give(string(text))
	}
	if err := createFile(*out, append(text, '\n')); err != nil {
		return fmt.Errorf("--out: %w", err)
	}
	t.note("Signed, in %s. Nothing was submitted.\n", signui.Name(*out))
	return nil
}

// readOperation reads the file with an operation, signed or not, as strictly as the
// registry would: a field that is misspelled would otherwise vanish, and be missing from
// what is shown.
func readOperation(path string) (*did.Operation, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, signui.Outside(err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxOpFile+1))
	if err != nil {
		return nil, signui.Outside(err)
	}
	if len(data) > maxOpFile {
		return nil, fmt.Errorf("%s: %w", signui.Name(path), did.ErrOperationTooLarge)
	}
	op, err := did.DecodeOperation(data)
	if err != nil {
		return nil, fmt.Errorf("%s holds no operation that the registry would take: %w", signui.Name(path), signui.Outside(err))
	}
	return op, nil
}

// unnamedDID stands for the DID of an --offline-head that does not say whose it is.
const unnamedDID = "unnamed"

// subject finds the DID that op is about, and what it changes. It refuses an operation
// that does not follow the DID's latest one.
func (t *signTool) subject(ctx context.Context, server, named, offline string, op *did.Operation, signer opSigner) (*registryView, string, error) {
	if op.Prev == nil {
		if offline != "" {
			return nil, "", errors.New("the operation makes a DID, so there is none before it: --offline-head does not go with it")
		}
		// The DID is the hash of the operation, its alg included.
		d, err := did.DeriveFromGenesis(op.ToUnsigned().Signed(signer.Algorithm(), ""))
		if err != nil {
			return nil, "", err
		}
		if named != "" && named != d {
			return nil, "", fmt.Errorf("the operation makes %s, not %s", d, named)
		}
		view, err := viewRegistry(ctx, t.directory(server))
		if err != nil {
			return nil, "", err
		}
		if head, err := view.head(ctx, d); err != nil {
			return nil, "", err
		} else if head != nil {
			return nil, "", fmt.Errorf("the operation makes %s, which exists", d)
		}
		return view, d, nil
	}

	var view *registryView
	if offline != "" {
		var err error
		if view, named, err = offlineView(offline, named); err != nil {
			return nil, "", err
		}
	} else {
		if named == "" {
			return nil, "", errors.New("the operation changes a DID and does not say which: give --did")
		}
		var err error
		if view, err = viewRegistry(ctx, t.directory(server)); err != nil {
			return nil, "", err
		}
		if _, err := view.live(ctx, named); err != nil {
			return nil, "", err
		}
	}
	head, err := view.head(ctx, named)
	if err != nil {
		return nil, "", err
	}
	if *op.Prev != head.CID {
		return nil, "", fmt.Errorf("the operation follows %s, and the latest one is %s: it was made for a state that the DID has left. Have it made again",
			signui.Quote(*op.Prev), head.CID)
	}
	return view, named, nil
}

// offlineView is the view of a machine that does not reach the registry, or must not: it
// knows the operation in the file at path alone. It returns the DID, which only a genesis
// tells.
func offlineView(path, named string) (*registryView, string, error) {
	head, err := readOperation(path)
	if err != nil {
		return nil, "", fmt.Errorf("--offline-head: %w", err)
	}
	cid, err := did.ComputeCID(head)
	if err != nil {
		return nil, "", fmt.Errorf("--offline-head: %w", signui.Outside(err))
	}
	if head.IsTombstone() {
		return nil, "", fmt.Errorf("--offline-head: the operation in %s deactivates the DID, so nothing can follow it", signui.Name(path))
	}
	d, log := unnamedDID, []store.OperationRecord{{CID: cid, Operation: *head}}
	if head.IsGenesis() {
		if d, err = did.DeriveFromGenesis(head); err != nil {
			return nil, "", fmt.Errorf("--offline-head: %w", signui.Outside(err))
		}
		if named != "" && named != d {
			return nil, "", fmt.Errorf("--offline-head: the operation in %s is of %s, not of %s", signui.Name(path), d, named)
		}
	} else if head.IsControlled() {
		// The rules ask in what era a car is, and only the whole log tells. With a
		// genesis in its place they judge the operation as far as the head goes.
		stand := store.OperationRecord{Operation: did.Operation{Type: did.OpTypeCreate, ControlCommitment: head.ControlCommitment}}
		log = append([]store.OperationRecord{stand}, log...)
	}
	log[0].DID, log[len(log)-1].DID = d, d
	return &registryView{sunset: sunset{unknown: errNotAsked}, partial: d == unnamedDID,
		logs: map[string][]store.OperationRecord{d: log}}, d, nil
}

// openingsFor returns the openings at hand for the car d: the one in the file at path or,
// without a path, dimocli's own record, if there is one.
func openingsFor(d, path string) ([]control.Opening, error) {
	if path == "" {
		o, err := LoadOpening(d)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil // The car's controller is then not known, which is said.
		}
		if err == nil {
			err = checkOpening(o)
		}
		if err != nil {
			return nil, fmt.Errorf("dimocli's own record of who controls the car, %s: %w", signui.Name(openingFilePath(d)), signui.Outside(err))
		}
		return []control.Opening{*o}, nil
	}
	o, err := readOpening(path)
	if err != nil {
		return nil, fmt.Errorf("--opening-file: %w", err)
	}
	return []control.Opening{*o}, nil
}

// readOpening reads the opening of a car's control commitment from a file as
// SaveOpening and `custody-proof --opening-file` write it.
func readOpening(path string) (*control.Opening, error) {
	o, err := decodeOpening(path)
	if err != nil {
		return nil, err
	}
	return o, checkOpening(o)
}

func decodeOpening(path string) (*control.Opening, error) {
	data, err := readSecretFile(path)
	if err != nil {
		return nil, signui.Outside(err)
	}
	var o control.Opening
	if err := json.Unmarshal(data, &o); err != nil || o.Controller == "" || o.Salt == "" {
		return nil, fmt.Errorf("%s holds no opening of a control commitment", signui.Name(path))
	}
	return &o, nil
}

// checkOpening refuses an opening whose controller is no DID. It can come from somebody
// else, and the registry never sees it: a commitment can be to anything.
func checkOpening(o *control.Opening) error {
	if !did.CanExist(o.Controller) {
		return fmt.Errorf("the opening names %s as the car's controller, which is no did:dimo DID", signui.Quote(o.Controller))
	}
	return nil
}
