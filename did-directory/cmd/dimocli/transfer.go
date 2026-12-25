package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"time"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
)

// runTransfer moves a controlled DID to a new controller of record and starts a
// new control era. The CLI can play both sides: it signs with the current
// custody key and generates the new controller's custody key and opening; or
// the new controller supplies its key, its acceptance and, with acceptance
// v2, its own commitment, whose opening it keeps.
func runTransfer(args []string) {
	fs := flag.NewFlagSet("transfer", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "directory server URL")
	didStr := fs.String("did", "", "controlled DID to transfer (required)")
	to := fs.String("to", "", "new controller of record DID (required)")
	newCustodyKey := fs.String("new-custody-key", "", "did:key of the custody key the new controller supplies; required with Turnkey, else one is generated and stored locally")
	newCustodyProof := fs.String("new-custody-proof", "", "the new controller's acceptance, signed with --new-custody-key (dimocli custody-proof): v1 over the car, --to and the next era, or v2 binding --commitment too; required with --new-custody-key")
	commitment := fs.String("commitment", "", "the new controller's control commitment for the next era, which its acceptance v2 binds; it keeps the opening, and none is made or stored here")
	erasable := fs.Bool("erasable", false, "let the new owner delete your data from before the sale: a later hard delete by them erases these eras too (default: keep it, protected)")
	publicOpening := fs.Bool("public-opening", false, publicOpeningUsage)
	tk := bindTurnkeyFlags(fs)
	fs.Parse(args)

	if err := tk.validate(); err != nil {
		fatal(err)
	}
	if err := tk.refuseSensitive(); err != nil {
		fatal(err)
	}
	if *didStr == "" || *to == "" {
		fmt.Fprintf(os.Stderr, "Error: --did and --to are required\n")
		os.Exit(1)
	}
	if !did.IsValidDID(*to) {
		fmt.Fprintf(os.Stderr, "Invalid --to: %s\n", *to)
		os.Exit(1)
	}

	c := client.New(*server)
	c.SetVerbose(isVerbose())
	req := transferArgs{Car: *didStr, To: *to, NewKey: *newCustodyKey, Proof: *newCustodyProof,
		Commitment: *commitment, Public: *publicOpening, Erasable: *erasable}
	if err := executeTransfer(context.Background(), c, tk, req, os.Stdout); err != nil {
		fatal(err)
	}
}

// transferArgs is one sale: the car, the new controller, what the new
// controller supplied, and the seller's choices.
type transferArgs struct {
	Car string
	To  string
	// NewKey is the new controller's custody did:key and Proof its acceptance
	// (custody-proof). An empty NewKey generates a key into the keystore.
	NewKey, Proof string
	// Commitment is the new controller's own control commitment for the next
	// era. With it Proof must be acceptance v2 binding it, and the seller
	// makes and keeps no opening; without it Proof is v1 and the seller makes
	// the opening.
	Commitment string
	// Public marks the opening the seller makes public (decision 47).
	Public bool
	// Erasable is the seller's consent that the new owner's later hard delete
	// reaches the eras before the sale (control.PriorEraErasable). The
	// default keeps them (control.PriorEraProtected).
	Erasable bool
}

// executeTransfer signs a transfer of a.Car to the controller a.To, which must
// be a live DID in the directory. a.NewKey is the new controller's custody
// did:key and a.Proof its acceptance of this transfer: v1 (verifyCustodyProof),
// or v2 binding a.Commitment (verifyCustodyProofV2), checked before anything
// is signed. An empty NewKey means generate one into the keystore, which
// Turnkey signing refuses: the key must be the buyer's, not one created in the
// seller's wallet. The transfer always writes the seller's prior-era choice
// (transferServices).
func executeTransfer(ctx context.Context, c *client.Client, tk *turnkeyFlags, a transferArgs, out io.Writer) error {
	if tk.enabled() && a.NewKey == "" {
		return errors.New("a Turnkey transfer needs --new-custody-key from the new controller")
	}
	if a.Commitment != "" {
		if a.NewKey == "" {
			return errors.New("--commitment is the new controller's: it comes with their --new-custody-key and an acceptance v2 binding it as --new-custody-proof")
		}
		if err := control.ValidateFormat(a.Commitment); err != nil {
			return fmt.Errorf("--commitment: %w", err)
		}
		if a.Public {
			return errors.New("--public-opening marks an opening the seller makes; with --commitment the new controller makes and keeps it")
		}
	}
	if a.NewKey != "" {
		if _, err := dimocrypto.DecodeDIDKey(a.NewKey); err != nil {
			return fmt.Errorf("--new-custody-key: %w", err)
		}
		if a.Proof == "" {
			return errNoCustodyProof
		}
	}
	if err := resolveController(ctx, c, a.To); err != nil {
		return err
	}

	cur, err := currentEra(ctx, c, a.Car)
	if err != nil {
		return err
	}
	nextEra := cur.Number + 1
	switch {
	case a.Commitment != "":
		if err := verifyCustodyProofV2(a.NewKey, a.Proof, a.Car, a.To, nextEra, custodyKindTransfer, a.Commitment); err != nil {
			return err
		}
	case a.NewKey != "":
		if err := verifyCustodyProof(a.NewKey, a.Proof, a.Car, a.To, nextEra); err != nil {
			return err
		}
	}
	prevCID, currentOp, err := getLatestCIDAndOp(ctx, c, a.Car)
	if err != nil {
		return fmt.Errorf("getting latest state: %w", err)
	}
	services, dropped := transferServices(currentOp.Services, a.Erasable)

	custodySigner, err := resolveSigner(ctx, tk, a.Car, currentOp, purposeTransfer)
	if err != nil {
		return err
	}
	newCustodyDIDKey, saveCustody := a.NewKey, func(string) error { return nil }
	if a.NewKey == "" {
		newCustodyDIDKey, saveCustody, err = newCustody(ctx, tk)
		if err != nil {
			return err
		}
	}
	// With the new controller's commitment the opening is theirs: nothing is
	// made or stored here.
	commitment, saveOpening := a.Commitment, func(string) error { return nil }
	if commitment == "" {
		var opening control.Opening
		opening, commitment, err = newCommitment(a.To, nextEra, a.Public)
		if err != nil {
			return fmt.Errorf("creating control commitment: %w", err)
		}
		saveOpening = func(d string) error { return SaveOpening(d, opening) }
	}
	effectiveAt := effectiveAfter(cur.Start, time.Now())

	op, err := signOpWith(ctx, custodySigner, &did.UnsignedOperation{
		Type:              did.OpTypeTransfer,
		RotationKeys:      []string{newCustodyDIDKey},
		AlsoKnownAs:       currentOp.AlsoKnownAs,
		Services:          services,
		ControlCommitment: &commitment,
		EffectiveAt:       &effectiveAt,
		Prev:              &prevCID,
	})
	if err != nil {
		return err
	}

	resp, err := c.Submit(ctx, a.Car, op)
	if err != nil {
		return fmt.Errorf("submitting transfer: %w", err)
	}

	if err := saveCustody(a.Car); err != nil {
		fmt.Fprint(os.Stderr, signui.Plainf("Warning: failed to save new custody key: %v\n", err))
	}
	if err := saveOpening(a.Car); err != nil {
		fmt.Fprint(os.Stderr, signui.Plainf("Warning: failed to save control opening: %v\n", err))
	}

	held := ""
	if a.Commitment != "" {
		held = "The new controller holds the opening; none was stored here.\n"
	}
	if len(dropped) > 0 {
		held += fmt.Sprintf("Services dropped: %q (a transfer carries only the prior-era marker)\n", dropped)
	}
	_, err = fmt.Fprint(out, signui.Plainf("Control transferred: %s\nNew era: %d (effective %s)\nPrior eras: %s\n",
		resp.DID, nextEra, effectiveAt, services[control.PriorEraServiceID].Endpoint)+held+signui.Plainf("CID: %s\n", resp.CID))
	return err
}

// transferServices is what a transfer writes: the seller's prior-era choice
// as its only service, protected unless erasable (design P2). A transfer
// stops copying the head's services, as the directory takes the marker only
// alone on a transfer; dropped names, sorted, the ones the head carried
// besides a marker, which the caller reports.
func transferServices(head map[string]did.Service, erasable bool) (map[string]did.Service, []string) {
	dropped := slices.Sorted(maps.Keys(withoutPriorEra(head)))
	mode := control.PriorEraProtected
	if erasable {
		mode = control.PriorEraErasable
	}
	return map[string]did.Service{control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: mode}}, dropped
}
