package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
)

// runMove hands a controlled DID's current era to another controller of
// record, as between two accounts of the same owner (design P1): the era's
// number, start and history stay, and only its commitment and the custody key
// change. The new account supplies its custody key, its commitment for the
// current era and its acceptance v2 of kind move (dimocli custody-proof
// --kind move); it keeps the opening, and dimocli writes none.
func runMove(args []string) {
	fs := flag.NewFlagSet("move", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "directory server URL")
	car := fs.String("car", "", "controlled DID to move (required)")
	to := fs.String("to", "", "the new account: the controller of record from now on (required)")
	newCustodyKey := fs.String("new-custody-key", "", "did:key of the custody key the new account supplies (required)")
	proof := fs.String("proof", "", "the new account's acceptance v2 of kind move, signed with --new-custody-key over the car, --to, the current era and --commitment (dimocli custody-proof --kind move) (required)")
	commitment := fs.String("commitment", "", "the new account's control commitment for the current era; it keeps the opening (required)")
	tk := bindTurnkeyFlags(fs)
	_ = fs.Parse(args)

	if err := tk.validate(); err != nil {
		fatal(err)
	}
	if err := tk.refuseSensitive(); err != nil {
		fatal(err)
	}
	if *car == "" || *to == "" {
		fmt.Fprintln(os.Stderr, "Error: --car and --to are required")
		os.Exit(1)
	}
	if !did.IsValidDID(*to) {
		fmt.Fprintf(os.Stderr, "Invalid --to: %s\n", *to)
		os.Exit(1)
	}

	c := client.New(*server)
	c.SetVerbose(isVerbose())
	a := moveArgs{Car: *car, To: *to, NewKey: *newCustodyKey, Proof: *proof, Commitment: *commitment}
	if err := executeMove(context.Background(), c, tk, a, os.Stdout); err != nil {
		fatal(err)
	}
}

// moveArgs is one move: the car, the new account, and what the new account
// supplied.
type moveArgs struct {
	Car, To string
	// NewKey is the new account's custody did:key, Proof its acceptance v2
	// of kind move, and Commitment its control commitment for the current
	// era, which the proof binds.
	NewKey, Proof, Commitment string
}

// executeMove signs a dimo_move of a.Car to a.To with the head's custody key.
// Everything the new account supplied is checked before anything is signed:
// the key decodes, a.To is a live DID, the commitment is well formed and not
// the current era's, and the proof is a.NewKey's acceptance v2 of kind move
// for the current era under that commitment. Only the rotation keys and the
// commitment change; the head's prior-era marker, if an erasable sale left
// one, is dropped, as the directory requires.
func executeMove(ctx context.Context, c *client.Client, tk *turnkeyFlags, a moveArgs, out io.Writer) error {
	if a.NewKey == "" {
		return errors.New("--new-custody-key is required: the new account's custody key, which signs for the car from now on")
	}
	if _, err := dimocrypto.DecodeDIDKey(a.NewKey); err != nil {
		return fmt.Errorf("--new-custody-key: %w", err)
	}
	if a.Commitment == "" {
		return errors.New("--commitment is required: the new account's control commitment for the current era")
	}
	if err := control.ValidateFormat(a.Commitment); err != nil {
		return fmt.Errorf("--commitment: %w", err)
	}
	if a.Proof == "" {
		return errors.New("--proof is required: the new account's acceptance v2 of kind move (dimocli custody-proof --kind move)")
	}
	if err := resolveController(ctx, c, a.To); err != nil {
		return err
	}

	cur, err := currentEra(ctx, c, a.Car)
	if err != nil {
		return err
	}
	if a.Commitment == cur.Commitment {
		return fmt.Errorf("--commitment is the current era's own: a move needs the new account's commitment for era %d", cur.Number)
	}
	if err := verifyCustodyProofV2(a.NewKey, a.Proof, a.Car, a.To, cur.Number, custodyKindMove, a.Commitment); err != nil {
		return err
	}
	prevCID, currentOp, err := getLatestCIDAndOp(ctx, c, a.Car)
	if err != nil {
		return fmt.Errorf("getting latest state: %w", err)
	}
	if !currentOp.IsControlled() {
		return fmt.Errorf("%s is not a controlled DID", a.Car)
	}

	custodySigner, err := resolveSigner(ctx, tk, a.Car, currentOp, purposeMove)
	if err != nil {
		return err
	}
	effectiveAt := effectiveAfter(cur.Start, time.Now())
	op, err := signOpWith(ctx, custodySigner, &did.UnsignedOperation{
		Type:                did.OpTypeMove,
		RotationKeys:        []string{a.NewKey},
		VerificationMethods: currentOp.VerificationMethods,
		AlsoKnownAs:         currentOp.AlsoKnownAs,
		Services:            withoutPriorEra(currentOp.Services),
		ControlCommitment:   &a.Commitment,
		EffectiveAt:         &effectiveAt,
		Prev:                &prevCID,
	})
	if err != nil {
		return err
	}

	resp, err := c.Submit(ctx, a.Car, op)
	if err != nil {
		return fmt.Errorf("submitting move: %w", err)
	}

	_, err = fmt.Fprint(out, signui.Plainf("Control moved: %s\nTo: %s\nEra: %d (kept; effective %s)\n"+
		"The new account holds the opening and the custody key; nothing was stored here.\nCID: %s\n",
		resp.DID, a.To, cur.Number, effectiveAt, resp.CID))
	return err
}
