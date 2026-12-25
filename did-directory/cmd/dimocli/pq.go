package main

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/b64url"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/strictjson"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
)

const pqUsage = `Usage: dimocli pq <command> [flags]

  keygen          make an ML-DSA key in a new file
  commit          commit the DID of a person or an org to post-quantum keys,
                  each of which can take the DID over after the sunset
  lock            give a DID post-quantum rotation keys: from then on no
                  classical key can change it
  reveal          after the sunset: take over a DID with a key that it is
                  committed to
  control-reveal  after the sunset: act for a car with its controller's keys
  prove           sign a nonce, to show that you have a key

dimocli pq <command> -h lists a command's flags. dimocli op sign signs any other
operation with a post-quantum key.
`

func runPQ(args []string) { exitWith(newSignTool().pq(context.Background(), args)) }

func (t *signTool) pq(ctx context.Context, args []string) error {
	if len(args) == 0 {
		t.help(pqUsage)
		return errors.New("a command is required")
	}
	switch args[0] {
	case "keygen":
		return t.keygen(args[1:])
	case "commit":
		return t.commit(ctx, args[1:])
	case "lock":
		return t.lock(ctx, args[1:])
	case "reveal":
		return t.reveal(ctx, args[1:])
	case "control-reveal":
		return t.controlReveal(ctx, args[1:])
	case "prove":
		return t.prove(ctx, args[1:])
	case "help", "-h", "-help", "--help":
		t.help(pqUsage)
		return nil
	default:
		t.help(pqUsage)
		return fmt.Errorf("unknown pq command: %s", signui.Quote(args[0]))
	}
}

// parseNone is parseOne for a command that takes flags alone.
func parseNone(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return err
	} else if err != nil {
		return errBadFlags
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q: every value goes with a flag", fs.Arg(0))
	}
	return nil
}

// keygen makes an ML-DSA key. The file holds its seed, and nothing shows it.
func (t *signTool) keygen(args []string) error {
	fs := t.flags("pq keygen", "[--alg ML-DSA-65|ML-DSA-87] --out <file>\n\n"+
		"Makes an ML-DSA key in a new file, 0600, and prints its did:key. The file is the only\n"+
		"copy of the key: back it up before a DID depends on it.\n")
	alg := fs.String("alg", didkey.AlgMLDSA65, "the key's algorithm: ML-DSA-65 or ML-DSA-87")
	out := fs.String("out", "", "the file to make; one that exists is never written over (required)")
	if err := parseNone(fs, args); err != nil {
		return err
	}
	params, ok := mldsaParams(*alg)
	if !ok {
		return fmt.Errorf("--alg is ML-DSA-65 or ML-DSA-87, not %q", *alg)
	}
	if *out == "" {
		return errors.New("--out is required: the file to make")
	}
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		return fmt.Errorf("making the key: %w", err)
	}
	didKey, err := writePQKey(*out, key)
	if err != nil {
		return signui.Outside(err)
	}
	t.note("%s\nin %s\nThat file is the only copy of it: back it up before a DID depends on it.\n", signui.DescribeKey(didKey), signui.Name(*out))
	return t.give(didKey)
}

// openingsFile is what somebody needs to open the commitments that they made, one day
// after the sunset and maybe with nothing else left: whose they are, on which network,
// and for each its key and its salt.
type openingsFile struct {
	DID       string      `json:"did"`
	Network   string      `json:"network"`
	CreatedAt string      `json:"createdAt"`
	Openings  []pqOpening `json:"openings"`
}

type pqOpening struct {
	Key        string `json:"key"` // the did:key
	Salt       string `json:"salt"`
	Commitment string `json:"commitment"`
	// SeedIndex is the i of a salt that comes from the key's own seed
	// (pqcommit.DeriveSalt). Without it the salt is random, and this file has the only
	// copy.
	SeedIndex *uint32 `json:"seedIndex,omitempty"`
}

// write makes the file and reads it back: after this the operation goes out.
func (f *openingsFile) write(path string) error {
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := createFile(path, append(data, '\n')); err != nil {
		return err
	}
	_, err = readOpeningsFile(path)
	return err
}

func readOpeningsFile(path string) (*openingsFile, error) {
	data, err := readSecretFile(path)
	if err != nil {
		return nil, signui.Outside(err)
	}
	var f openingsFile
	if err := strictjson.Decode(data, &f); err != nil {
		return nil, fmt.Errorf("%s holds no openings of commitments", signui.Name(path)) // The error could quote a salt.
	}
	for i, o := range f.Openings {
		if !pqcommit.Opens([]string{o.Commitment}, o.Key, o.Salt) {
			return nil, fmt.Errorf("%s is damaged: opening %d does not open its commitment", signui.Name(path), i+1)
		}
	}
	return &f, nil
}

const commitUsage = `<did> (--key <did:key> | --key-file <file> | --kms-key <arn>)... --openings <file> [flags]

Commits a person's or an org's DID to up to 3 post-quantum keys. Nobody sees which.
After the sunset each of them alone can take the DID over (dimocli pq reveal). The
commitments take the place of all that the DID has. A car needs none: its controller's
keys act for it.

What opens the commitments is written to --openings before they are submitted. Keep
that file with the keys. For a key from a key file the salts come from its seed, so
the key file alone is enough too. Use one key file for one DID: the same key and salt
on two DIDs make the same commitment, and show that they belong together. With
--random-salt they don't, and then the openings file is all that opens them.
`

// commit replaces the pqCommits of a DID.
func (t *signTool) commit(ctx context.Context, args []string) error {
	fs := t.flags("pq commit", commitUsage)
	server := fs.String("server", defaultServer(), "directory server URL")
	names := bindNewKeyFlags(fs)
	openings := fs.String("openings", "", "the new file for what opens the commitments, 0600 (required)")
	random := fs.Bool("random-salt", false, "take no salt from the seed of a --key-file: only the openings file opens the commitment then")
	yes := fs.Bool("yes", false, "commit without asking")
	tk := bindTurnkeyFlags(fs)
	d, err := parseOne(fs, args, "one DID")
	if err != nil {
		return err
	}
	if err := tk.validate(); err != nil {
		return err
	}
	if *openings == "" {
		return errors.New("--openings is required: without what is in that file nobody can open the commitments")
	}
	if err := checkNoFile(*openings); err != nil {
		return fmt.Errorf("--openings: %w", err)
	}
	added, err := t.newKeys(ctx, names)
	if err != nil {
		return err
	}
	if len(added) == 0 || len(added) > pqcommit.Max {
		return fmt.Errorf("a DID is committed to 1 to %d keys, and %d are given (--key, --key-file, --kms-key)", pqcommit.Max, len(added))
	}

	c := t.directory(*server)
	view, err := viewRegistry(ctx, c)
	if err != nil {
		return err
	}
	head, err := view.live(ctx, d)
	if err != nil {
		return err
	}
	switch {
	case head.Operation.IsControlled():
		return fmt.Errorf("%s is a car, which carries no commitments (%w): after the sunset the post-quantum keys of its controller act for it. Commit the controller", d, did.ErrPQCommitOnControlled)
	case did.StateOf(&head.Operation) == did.StateLocked:
		return fmt.Errorf("%s is locked, so its post-quantum keys can change it already: %w", d, did.ErrCommitOnLockedDID)
	}
	log, err := view.log(ctx, d)
	if err != nil {
		return err
	}
	file := &openingsFile{DID: d, Network: view.network, CreatedAt: t.now().UTC().Format(time.RFC3339)}
	for _, k := range added {
		o, err := newOpening(k, log, *random)
		if err != nil {
			return err
		}
		file.Openings = append(file.Openings, *o)
	}

	next := keepState(head)
	next.PQCommits = nil
	for _, o := range file.Openings {
		next.PQCommits = append(next.PQCommits, o.Commitment)
	}
	slices.Sort(next.PQCommits)
	signer, err := resolveSigner(ctx, tk, d, &head.Operation, purposeUpdate)
	if err != nil {
		return signui.Outside(err)
	}
	p, err := t.propose(ctx, view, d, next, signer.DIDKey(), signer.Algorithm(), nil)
	if err != nil {
		return hint(err, d, head.Operation.IsControlled())
	}
	if n := untested(added); n != "" {
		p.notes = append(p.notes, n)
	}
	if slices.ContainsFunc(file.Openings, func(o pqOpening) bool { return o.SeedIndex != nil }) {
		p.notes = append(p.notes, paragraph("NOTE: the salt of a commitment to a key from a --key-file comes from the seed in that file, so that "+
			"the seed alone can open it. Another DID that is committed with the same key file shows the same commitment. Everybody can then see "+
			"that the two DIDs belong together, and nothing takes that back. A key file of its own for each DID avoids it, and so does "+
			"--random-salt."))
	}
	question := "Commit the DID to these keys?"
	if len(head.Operation.PQCommits) > 0 {
		question = "Drop the commitments that the DID has, and commit it to these keys?"
	}
	op, err := t.confirmed(ctx, p, signer, *yes, question)
	if err != nil {
		return err
	}

	if err := file.write(*openings); err != nil {
		return fmt.Errorf("--openings: %w. Nothing was submitted", err)
	}
	cid, err := submit(ctx, c, d, op)
	if err != nil {
		// It can still be stored after a look at the DID, so a look is no reason to delete them.
		own := "If the operation is stored, now or in a moment, the openings are what opens the commitments. Keep them until a later commit " +
			"or lock of the DID has gone through. They are in"
		if saysNo(err) {
			own = "The openings that were made for it open nothing. They are in"
		}
		return fmt.Errorf("%w\n%s", err, paragraph(own, signui.Name(*openings)))
	}
	if err := t.say("Committed: %s\nCID: %s\nOpenings: %s\n", d, cid, signui.Name(*openings)); err != nil {
		return err
	}
	for _, o := range file.Openings {
		how := "its salt is random, and only that file has it"
		if o.SeedIndex != nil {
			how = fmt.Sprintf("its salt is number %d of the key's seed", *o.SeedIndex)
		}
		if err := t.say("  %s\n    %s\n    %s\n", o.Commitment, signui.DescribeKey(o.Key), how); err != nil {
			return err
		}
	}
	return readBack(ctx, c, d, cid, next.PQCommits)
}

// newOpening makes the opening of a new commitment to k: with the next salt of the
// key's seed that no operation in log has used, or with a random one if that is asked for,
// or if the seed is not here.
func newOpening(k newPQKey, log []store.OperationRecord, random bool) (*pqOpening, error) {
	o := &pqOpening{Key: k.did}
	var err error
	if !random && k.held != nil && k.held.seed != nil {
		var used []string
		for i := range log {
			used = append(used, log[i].Operation.PQCommits...)
		}
		i, ok := pqcommit.NextIndex(k.held.seed, k.did, used)
		if !ok {
			return nil, fmt.Errorf("the seed of %s has no salt left: make a new key", signui.DescribeKey(k.did))
		}
		o.SeedIndex = &i
		o.Salt, err = pqcommit.DeriveSalt(k.held.seed, i)
	} else {
		o.Salt, err = pqcommit.NewSalt()
	}
	if err != nil {
		return nil, err
	}
	o.Commitment, err = pqcommit.Commit(o.Key, o.Salt)
	return o, err
}

// keepState is an update of head that changes nothing. The prior-era marker is no state,
// and only a transfer carries it.
func keepState(head *store.OperationRecord) *did.UnsignedOperation {
	op := &head.Operation
	return &did.UnsignedOperation{
		Type:                did.OpTypeCreate,
		RotationKeys:        op.RotationKeys,
		VerificationMethods: op.VerificationMethods,
		AlsoKnownAs:         op.AlsoKnownAs,
		Services:            withoutPriorEra(op.Services),
		ControlCommitment:   op.ControlCommitment,
		PQCommits:           op.PQCommits,
		Prev:                &head.CID,
	}
}

// hint adds to the refusal of a classical signature the command that would do.
func hint(err error, d string, car bool) error {
	switch {
	case !errors.Is(err, did.ErrClassicalAfterSunset):
		return err
	case car:
		return fmt.Errorf("%w.\nThe post-quantum keys of the car's controller can change it now:\n  dimocli pq control-reveal %s", err, d)
	default:
		return fmt.Errorf("%w.\nA key that the DID is committed to can take it over now:\n  dimocli pq reveal %s", err, d)
	}
}

// submit sends a signed operation and returns its CID. If that fails without a clear no,
// the directory may have stored the operation before the answer was lost, so the error says
// how to look.
func submit(ctx context.Context, c *client.Client, d string, op *did.Operation) (string, error) {
	cid, err := did.ComputeCID(op)
	if err != nil {
		return "", err
	}
	look := paragraph("The operation may be stored all the same, so look before you run this again. If it is, this address shows this cid:",
		signui.Name(c.BaseURL())+"/"+d+"/data", cid)
	resp, err := c.Submit(ctx, d, op)
	if saysNo(err) {
		return "", fmt.Errorf("%w.\nThe directory refused the operation, and nothing was stored.", signui.Outside(err))
	}
	if err != nil {
		return "", fmt.Errorf("%w.\n%s", signui.Outside(err), look)
	}
	if resp.CID != cid {
		return "", fmt.Errorf("the directory says that it stored another operation than the one sent:\n%s.\n%s", signui.Name(resp.CID), look)
	}
	return cid, nil
}

// saysNo reports whether err is an answer after which the operation is certainly not
// stored: one that judges the operation itself, as every process of the registry would.
//
// A 5xx can come from what stands between, after the registry has stored it. So can a 408.
// Something on the way may also have sent the operation twice, and this is the answer to the
// second one. So a 409 is unclear, since the other head that the DID has by then may be this
// very operation, and so is a 429, which is given before anybody looks at the DID. And so is a
// 503 with which the registry says that it takes no writes now: that is about one process and
// one moment, and the first one may still be waiting for its turn in another.
func saysNo(err error) bool {
	var answer *client.StatusError
	if !errors.As(err, &answer) {
		return false
	}
	switch answer.Status {
	case http.StatusRequestTimeout, http.StatusConflict, http.StatusTooManyRequests:
		return false
	default:
		return answer.Status >= 400 && answer.Status < 500
	}
}

// readBack checks that the DID still says what the operation cid just set. Whoever has
// a stolen copy of its classical key can replace the commitments at any time until the
// sunset, and nothing but such a look shows it.
func readBack(ctx context.Context, c *client.Client, d, cid string, commits []string) error {
	now, err := c.Data(ctx, d)
	if err != nil {
		return fmt.Errorf("the DID was committed, but reading it back failed: %w.\n%s", signui.Outside(err),
			paragraph("Look at this address: its pqCommits must be the ones above.", signui.Name(c.BaseURL())+"/"+d+"/data"))
	}
	if slices.Equal(now.PQCommits, commits) {
		if now.CID == cid {
			return nil
		}
		return errors.New(paragraph("somebody else has changed the DID since. The commitments are still yours. If that was not you, your "+
			"classical key is stolen. This operation follows yours:", signui.Name(now.CID)) + "\n" + stolenKeyHelp(d))
	}
	theirs := "\n  none"
	if len(now.PQCommits) > 0 {
		theirs = listed(now.PQCommits, signui.Name)
	}
	return errors.New(paragraph("the DID does not carry the commitments that were just accepted. If that was not you, your classical key is "+
		"stolen, and whoever has it gets the DID at the sunset. This operation has replaced them:", signui.Name(now.CID)) +
		"\nThe commitments are now" + theirs + "\n" + stolenKeyHelp(d))
}

// stolenKeyHelp is what the owner of a DID can do about a stolen classical key, before
// the sunset. The thief can do the same, so it is a race.
func stolenKeyHelp(d string) string {
	return signui.Fill(`Act before they do. Either of these shuts them out:
  - dimocli pq lock ` + d + `
with post-quantum keys of yours. That is one step, and for good.
  - dimocli rotate --did ` + d + `
and then dimocli pq commit again with a new --openings file: a rotation keeps the commitments that the DID has, and those may be theirs.
If your key is refused because it is no longer a rotation key, they were first and have the DID. Nothing in the registry gives it back: tell those who rely on it.`)
}

const lockUsage = `<did> (--key <did:key> | --key-file <file> | --kms-key <arn>)... [flags]

Locks a DID: its rotation keys become the post-quantum keys that are given, and its
commitments go. No classical key can change it from then on, before or after the
sunset, and none can undo the lock. Give two keys, kept apart: a DID whose keys are
all lost can never be changed again.

A car is only as strong as its controller, so lock that first. The registry does not
know who controls a car. The opening of its control commitment tells, from
--opening-file or from dimocli's own record.
`

// lock gives a DID post-quantum rotation keys.
func (t *signTool) lock(ctx context.Context, args []string) error {
	fs := t.flags("pq lock", lockUsage)
	server := fs.String("server", defaultServer(), "directory server URL")
	names := bindNewKeyFlags(fs)
	oneKey := fs.Bool("one-key", false, "lock the DID to one key alone, although nothing recovers it if that is lost")
	openingFile := fs.String("opening-file", "", "for a car: the opening of its control commitment (default: dimocli's own record)")
	anyController := fs.Bool("controller-not-locked", false, "lock a car although its controller is not locked, or not known")
	yes := fs.Bool("yes", false, "lock without asking")
	tk := bindTurnkeyFlags(fs)
	d, err := parseOne(fs, args, "one DID")
	if err != nil {
		return err
	}
	if err := tk.validate(); err != nil {
		return err
	}
	if err := tk.refuseOnboarding("the onboarding credential can't lock a DID"); err != nil {
		return err
	}
	keys, err := t.newKeys(ctx, names)
	if err != nil {
		return err
	}
	switch {
	case len(keys) == 0:
		return errors.New("the keys to lock the DID to are required: --key, --key-file or --kms-key, twice")
	case len(keys) == 1 && !*oneKey:
		return errors.New("one key is given. If that is lost, nobody can ever change the DID again: give a second one, or say --one-key")
	}

	c := t.directory(*server)
	view, err := viewRegistry(ctx, c)
	if err != nil {
		return err
	}
	head, err := view.live(ctx, d)
	if err != nil {
		return err
	}
	if did.StateOf(&head.Operation) == did.StateLocked {
		return fmt.Errorf("%s is locked already. One of its ML-DSA keys can give it others, with dimocli op sign", d)
	}
	var openings []control.Opening
	if head.Operation.IsControlled() {
		if openings, err = openingsFor(d, *openingFile); err != nil {
			return err
		}
		if err := checkCarLock(ctx, view, head, openings, *anyController); err != nil {
			return err
		}
	}

	next := keepState(head)
	next.PQCommits, next.RotationKeys = nil, nil
	for _, k := range keys {
		next.RotationKeys = append(next.RotationKeys, k.did)
	}
	signer, err := resolveSigner(ctx, tk, d, &head.Operation, purposeUpdate)
	if err != nil {
		return signui.Outside(err)
	}
	p, err := t.propose(ctx, view, d, next, signer.DIDKey(), signer.Algorithm(), openings)
	if err != nil {
		return hint(err, d, head.Operation.IsControlled())
	}
	if n := untested(keys); n != "" {
		p.notes = append(p.notes, n)
	}
	op, err := t.confirmed(ctx, p, signer, *yes, "Lock the DID to these keys, for good?")
	if err != nil {
		return err
	}
	cid, err := submit(ctx, c, d, op)
	if err != nil {
		return err
	}
	return t.say("Locked: %s\nCID: %s\nFrom now on one of its ML-DSA keys signs its operations: dimocli op sign\n", d, cid)
}

// checkCarLock refuses to lock a car whose controller is not locked, unless told to: a
// lock that the controller's classical key can undo at the sunset protects nothing.
func checkCarLock(ctx context.Context, view *registryView, head *store.OperationRecord, openings []control.Opening, anyway bool) error {
	who, err := view.controllerOf(ctx, head.Operation.ControlCommitment, openings)
	switch {
	case err != nil:
		return err
	case anyway || who != nil && who.state == did.StateLocked:
		return nil
	case who != nil:
		return errors.New("the car's controller is not locked. It is\n" + who.String() + ".\n" +
			paragraph("Whoever takes the controller with its classical key before the sunset would have the car after it. "+
				"Lock the controller first, or say --controller-not-locked:", "  dimocli pq lock "+who.did))
	case len(openings) > 0:
		return errors.New("the opening does not fit the car's control commitment, so who controls the car is not known. " +
			"Give the opening of its present era with --opening-file, or say --controller-not-locked")
	default:
		return errors.New("a car is only as strong as its controller, and who that is the registry does not know. " +
			"Give the opening of the car's control commitment with --opening-file, or say --controller-not-locked")
	}
}

// confirmed shows p, asks, and signs it.
func (t *signTool) confirmed(ctx context.Context, p *proposal, signer opSigner, yes bool, question string) (*did.Operation, error) {
	if err := t.show(p); err != nil {
		return nil, err
	}
	if err := t.prompt.Confirm(yes, question); err != nil {
		return nil, err
	}
	return t.sign(ctx, p, signer)
}

const revealUsage = `<did> (--key-file <file> | --kms-key <arn>) [--openings <file> | --salt <salt>] [flags]

After the sunset: takes over a DID with a key that it is committed to, and locks it to
that key, or to those of --rotation-key. The key and its salt become public.

The salt is found from a key file by itself. For a key in KMS, and for one that was
committed to by its did:key alone, it is in the openings file.
`

// reveal opens one of a DID's pqCommits.
func (t *signTool) reveal(ctx context.Context, args []string) error {
	fs := t.flags("pq reveal", revealUsage)
	server := fs.String("server", defaultServer(), "directory server URL")
	key := bindSignerFlags(fs, "the key that the DID is committed to")
	openings := fs.String("openings", "", "the openings file that pq commit wrote")
	salt := fs.String("salt", "", "the salt of the commitment, 43 characters")
	var rotation repeated
	fs.Var(&rotation, "rotation-key", "a did:key that can change the DID from now on, repeated for more than one (default: the key that is revealed)")
	yes := fs.Bool("yes", false, "reveal without asking")
	d, err := parseOne(fs, args, "one DID")
	if err != nil {
		return err
	}
	if err := key.check(); err != nil {
		return err
	}
	if *openings != "" && *salt != "" {
		return errors.New("--openings and --salt both give the salt: give one")
	}
	c := t.directory(*server)
	view, err := viewRegistry(ctx, c)
	if err != nil {
		return err
	}
	if err := view.sunset.open(t.now()); err != nil {
		return err
	}
	head, err := view.live(ctx, d)
	if err != nil {
		return err
	}
	switch commits := head.Operation.PQCommits; {
	case head.Operation.IsControlled():
		return fmt.Errorf("%s is a car, which carries no commitments (%w): its controller acts for it, with dimocli pq control-reveal", d, did.ErrNothingToReveal)
	case len(commits) == 0:
		return fmt.Errorf("%s carries no commitments: %w", d, did.ErrNothingToReveal)
	}
	signer, err := t.openPQ(ctx, key)
	if err != nil {
		return err
	}
	if *salt == "" {
		if *salt, err = findSalt(d, view.network, &head.Operation, signer, *openings); err != nil {
			return err
		}
	}

	next := keepState(head)
	next.PQCommits = nil
	next.PQReveal = &did.PQReveal{Key: signer.DIDKey(), Salt: *salt}
	return t.takeOver(ctx, c, view, d, next, signer, rotation, nil, *yes, "Reveal this key and take the DID over with it?")
}

// findSalt returns the salt that opens one of head's commitments with signer's key: from
// the openings file at path, or from the key's own seed.
func findSalt(d, network string, head *did.Operation, signer *heldKey, path string) (string, error) {
	if path == "" {
		if signer.seed == nil {
			return "", errors.New("KMS does not give a key's salts: give the openings file (--openings), or --salt")
		}
		if _, salt, ok := pqcommit.FindSalt(signer.seed, signer.DIDKey(), head.PQCommits); ok {
			return salt, nil
		}
		return "", fmt.Errorf("%w: neither is any of them made with this key and a salt of its seed. If it was committed to by its did:key alone, or with --random-salt, the openings file has the salt (--openings)", did.ErrRevealMismatch)
	}
	f, err := readOpeningsFile(path)
	if err != nil {
		return "", fmt.Errorf("--openings: %w", err)
	}
	if f.DID != d || f.Network != network {
		return "", fmt.Errorf("--openings: %s is for %s on the network %s, not for %s on %s", signui.Name(path), signui.Quote(f.DID), signui.Quote(f.Network), d, signui.Name(network))
	}
	for _, o := range f.Openings {
		if o.Key == signer.DIDKey() && slices.Contains(head.PQCommits, o.Commitment) {
			return o.Salt, nil
		}
	}
	return "", fmt.Errorf("%w: neither has %s one for this key that the DID still carries", did.ErrRevealMismatch, signui.Name(path))
}

const controlRevealUsage = `<car> --opening-file <file> (--key-file <file> | --kms-key <arn>) [--rotation-key <did:key>]... [flags]

After the sunset: changes a car with a post-quantum key of its controller, whatever
keys the car has. The controller must be locked: a person or an org that is committed
reveals first (dimocli pq reveal). It becomes public that the controller has this car.
`

// controlReveal has a car's controller act for it.
func (t *signTool) controlReveal(ctx context.Context, args []string) error {
	fs := t.flags("pq control-reveal", controlRevealUsage)
	server := fs.String("server", defaultServer(), "directory server URL")
	key := bindSignerFlags(fs, "a rotation key of the car's controller")
	openingFile := fs.String("opening-file", "", "the opening of the car's control commitment (default: dimocli's own record)")
	var rotation repeated
	fs.Var(&rotation, "rotation-key", "a did:key that can change the car from now on, repeated for more than one (default: the key that signs)")
	yes := fs.Bool("yes", false, "sign without asking")
	d, err := parseOne(fs, args, "one car's DID")
	if err != nil {
		return err
	}
	if err := key.check(); err != nil {
		return err
	}
	c := t.directory(*server)
	view, err := viewRegistry(ctx, c)
	if err != nil {
		return err
	}
	if err := view.sunset.open(t.now()); err != nil {
		return err
	}
	head, err := view.live(ctx, d)
	if err != nil {
		return err
	}
	if !head.Operation.IsControlled() {
		return fmt.Errorf("%s is no car, so nobody controls it: %w", d, did.ErrNothingToReveal)
	}
	openings, err := openingsFor(d, *openingFile)
	if err != nil {
		return err
	}
	if len(openings) == 0 {
		return errors.New("who controls the car the registry does not know: give the opening of its control commitment with --opening-file")
	}
	who, err := view.controllerOf(ctx, head.Operation.ControlCommitment, openings)
	switch {
	case err != nil:
		return err
	case who == nil:
		return fmt.Errorf("the opening is not of the car's present control commitment: %w", did.ErrRevealMismatch)
	case who.state == did.StateCommitted:
		return fmt.Errorf("%w. It is\n%s.\nIt reveals first: dimocli pq reveal %s", did.ErrControllerNotLocked, who, who.did)
	case who.state != did.StateLocked:
		return fmt.Errorf("%w, so it can't act for the car. It is\n%s", did.ErrControllerNotLocked, who)
	}
	controller, err := view.head(ctx, who.did)
	if err != nil {
		return err
	}
	signer, err := t.openPQ(ctx, key)
	if err != nil {
		return err
	}

	next := keepState(head)
	next.ControlReveal = &did.ControlReveal{Controller: who.did, ControllerHead: controller.CID, Era: who.era, Salt: openings[0].Salt}
	return t.takeOver(ctx, c, view, d, next, signer, rotation, openings, *yes, "Reveal who controls the car, and give it these rotation keys?")
}

// takeOver gives next, which carries a reveal, its rotation keys, those named or else the
// signer's, has it confirmed, signs and submits it.
func (t *signTool) takeOver(ctx context.Context, c *client.Client, view *registryView, d string, next *did.UnsignedOperation, signer *heldKey,
	rotation []string, openings []control.Opening, yes bool, question string) error {
	next.RotationKeys = []string{signer.DIDKey()}
	if len(rotation) > 0 {
		next.RotationKeys = rotation
	}
	p, err := t.propose(ctx, view, d, next, signer.DIDKey(), signer.Algorithm(), openings)
	if err != nil {
		return err
	}
	var others []newPQKey
	for _, k := range next.RotationKeys {
		if k != signer.DIDKey() {
			others = append(others, newPQKey{did: k})
		}
	}
	if n := untested(others); n != "" {
		p.notes = append(p.notes, n)
	}
	op, err := t.confirmed(ctx, p, signer, yes, question)
	if err != nil {
		return err
	}
	cid, err := submit(ctx, c, d, op)
	if err != nil {
		return err
	}
	return t.say("Revealed: %s\nCID: %s\nClass: %s\n", d, cid, className(did.StateOf(op)))
}

const proveUsage = `--nonce <nonce> (--key-file <file> | --kms-key <arn>)

Signs a nonce, 32 bytes in base64url, to show whoever gave it to you that you have the
key. The signature is good for that alone (did:dimo/keyproof/v1), and goes to stdout.
`

// prove signs a nonce with a post-quantum key.
func (t *signTool) prove(ctx context.Context, args []string) error {
	fs := t.flags("pq prove", proveUsage)
	nonce := fs.String("nonce", "", "the nonce, 43 characters of base64url (required)")
	key := bindSignerFlags(fs, "the key to prove")
	if err := parseNone(fs, args); err != nil {
		return err
	}
	if err := key.check(); err != nil {
		return err
	}
	raw, err := b64url.Decode(*nonce)
	if err != nil || len(raw) != 32 {
		return errors.New("--nonce takes 32 bytes in base64url without padding, which are 43 characters")
	}
	signer, err := t.openPQ(ctx, key)
	if err != nil {
		return err
	}
	sig, err := signer.SignDomain(ctx, didkey.DomainKeyProof, raw)
	if err != nil {
		return err
	}
	t.note("Signed the nonce with\n  %s\n", signui.DescribeKey(signer.DIDKey()))
	return t.give(sig)
}
