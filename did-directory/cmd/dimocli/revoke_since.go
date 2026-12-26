package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
)

// runRevokeSince records a compromise window for a controlled DID, ends the
// current era and rotates its custody key in the same operation. Control stays
// with the same controller: the new era's commitment opens to the same DID.
func runRevokeSince(args []string) {
	fs := flag.NewFlagSet("revoke-since", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "directory server URL")
	didStr := fs.String("did", "", "controlled DID (required)")
	since := fs.String("since", "", "start of the compromise window (RFC3339, required)")
	publicOpening := fs.Bool("public-opening", false, publicOpeningUsage)
	tk := bindTurnkeyFlags(fs)
	fs.Parse(args)

	if err := tk.validate(); err != nil {
		fatal(err)
	}
	if err := tk.refuseSensitive(); err != nil {
		fatal(err)
	}
	if *didStr == "" || *since == "" {
		fmt.Fprintf(os.Stderr, "Error: --did and --since are required\n")
		os.Exit(1)
	}
	if _, err := time.Parse(time.RFC3339, *since); err != nil {
		fmt.Fprint(os.Stderr, signui.Plainf("Invalid --since: %v\n", err))
		os.Exit(1)
	}

	c := client.New(*server)
	c.SetVerbose(isVerbose())
	ctx := context.Background()

	prevCID, currentOp, err := getLatestCIDAndOp(ctx, c, *didStr)
	if err != nil {
		fmt.Fprint(os.Stderr, signui.Plainf("Error getting latest state: %v\n", err))
		os.Exit(1)
	}
	if !currentOp.IsControlled() {
		fmt.Fprintf(os.Stderr, "Error: %s is not a controlled DID\n", *didStr)
		os.Exit(1)
	}

	cur, err := currentEra(ctx, c, *didStr)
	if err != nil {
		fmt.Fprint(os.Stderr, signui.Plainf("Error: %v\n", err))
		os.Exit(1)
	}

	// The revocation ends the era, so control has to be re-committed. The
	// controller does not change: only the era number and the salt do.
	oldOpening, err := LoadOpening(*didStr)
	if err != nil {
		fmt.Fprint(os.Stderr, signui.Plainf("Error: no control opening available for %s: %v\n", *didStr, err))
		os.Exit(1)
	}

	custodySigner, err := resolveSigner(ctx, tk, *didStr, currentOp, purposeRevoke)
	if err != nil {
		fatal(err)
	}
	newCustodyDIDKey, saveCustody, err := newCustody(ctx, tk)
	if err != nil {
		fatal(err)
	}
	nextEra := cur.Number + 1
	newOpening, commitment, err := newCommitment(oldOpening.Controller, nextEra, *publicOpening)
	if err != nil {
		fmt.Fprint(os.Stderr, signui.Plainf("Error creating control commitment: %v\n", err))
		os.Exit(1)
	}
	issued := time.Now().UTC().Format(time.RFC3339)

	op, err := signOpWith(ctx, custodySigner, buildRevokeSince(currentOp, prevCID, newCustodyDIDKey, commitment, *since, issued))
	if err != nil {
		fatal(err)
	}

	resp, err := c.Submit(ctx, *didStr, op)
	if err != nil {
		fmt.Fprint(os.Stderr, signui.Plainf("Error submitting revocation: %v\n", err))
		os.Exit(1)
	}

	if err := saveCustody(*didStr); err != nil {
		fmt.Fprint(os.Stderr, signui.Plainf("Warning: failed to save new custody key: %v\n", err))
	}
	if err := SaveOpening(*didStr, newOpening); err != nil {
		fmt.Fprint(os.Stderr, signui.Plainf("Warning: failed to save control opening: %v\n", err))
	}

	fmt.Print(signui.Plainf("Revocation window recorded: %s\n", resp.DID))
	fmt.Printf("Compromise window: [%s, %s]\n", *since, issued)
	fmt.Printf("New era: %d (starts %s) — grants rooted in its control and committed inside the window are void; earlier ones stand\n", nextEra, issued)
	fmt.Print(signui.Plainf("Custody key rotated. CID: %s\n", resp.CID))
}

// buildRevokeSince ends the current era at issued with the compromise window
// from since, rotates custody to newDIDKey and re-commits control as
// commitment. The rest of the state stays, but the prior-era marker, which
// only a transfer carries: the directory refuses it here.
func buildRevokeSince(current *did.Operation, prevCID, newDIDKey, commitment, since, issued string) *did.UnsignedOperation {
	return &did.UnsignedOperation{
		Type:                did.OpTypeRevokeSince,
		RotationKeys:        []string{newDIDKey},
		VerificationMethods: current.VerificationMethods,
		AlsoKnownAs:         current.AlsoKnownAs,
		Services:            withoutPriorEra(current.Services),
		ControlCommitment:   &commitment,
		RevokeSince:         &since,
		EffectiveAt:         &issued,
		Prev:                &prevCID,
	}
}
