package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
)

// custodyProofHeader is the first line of the text a custody proof signs. It
// says what the signature is for, and, not being JSON, it can never be a DID
// operation, which is JSON, nor dauth's sign-in text.
const custodyProofHeader = "DIMO custody acceptance v1"

// custodyProofHeaderV2 heads acceptance v2, which also binds the kind of
// hand-over and the new controller's own commitment (design S1).
const custodyProofHeaderV2 = "DIMO custody acceptance v2"

// The kinds of hand-over an acceptance v2 names: a dimo_move keeps the era, a
// dimo_transfer starts the next one.
const (
	custodyKindTransfer = "transfer"
	custodyKindMove     = "move"
)

// errNoCustodyProof is a given custody key with no acceptance from its holder.
var errNoCustodyProof = errors.New("--new-custody-key needs --new-custody-proof: the new controller's signature with that key over the car, --to and the next era (dimocli custody-proof makes it)")

// custodyAcceptance is the text a new controller's custody key signs to accept
// a transfer (R3-F3): the header, then the car, the new controller of record
// and the era the transfer starts, one per line, with no trailing newline:
//
//	DIMO custody acceptance v1
//	Car: <car DID>
//	To: <new controller DID>
//	Era: <next era, decimal>
//
// The proof is the key's base64url r||s signature over the SHA-256 of these
// UTF-8 bytes, the form DID operations are signed in, so a Turnkey account
// makes one with sign_raw_payload (PAYLOAD_ENCODING_TEXT_UTF8,
// HASH_FUNCTION_SHA256).
func custodyAcceptance(car, to string, era uint64) []byte {
	return []byte(fmt.Sprintf("%s\nCar: %s\nTo: %s\nEra: %d", custodyProofHeader, car, to, era))
}

// custodyAcceptanceV2 is acceptance v2 (design S1): v1's lines under the v2
// header, then the kind (custodyKindMove or custodyKindTransfer) and the
// control commitment the new controller made for era, with no trailing
// newline:
//
//	DIMO custody acceptance v2
//	Car: <car DID>
//	To: <new controller DID>
//	Era: <era, decimal>
//	Kind: move|transfer
//	Commitment: <controlCommitment>
//
// It is signed as v1 is. The commitment line is what lets the new controller
// keep its own opening: the seller signs the commitment it was given, and the
// proof shows it came from the holder of the new key.
//
// Which era the Era line names (design S1) follows from the kind, and is the
// era the commitment opens: a move names the current era, the one it
// re-commits and keeps; a transfer names the next era, current + 1, the one
// the buyer's opening opens. Every implementation must sign that number: the
// verifiers (verifyCustodyProofV2 here, the SDK's) refuse any other.
func custodyAcceptanceV2(car, to string, era uint64, kind, commitment string) []byte {
	return []byte(fmt.Sprintf("%s\nCar: %s\nTo: %s\nEra: %d\nKind: %s\nCommitment: %s",
		custodyProofHeaderV2, car, to, era, kind, commitment))
}

// verifyCustodyProof checks that proof is newKey's acceptance of car going to
// to at era. The key becomes the only one that can ever sign for the car
// again, so a key nobody holds (a typo: did:key has no checksum) or one
// meant for another transfer must stop here.
func verifyCustodyProof(newKey, proof, car, to string, era uint64) error {
	if proof == "" {
		return errNoCustodyProof
	}
	if err := dimocrypto.VerifyWithDIDKey(newKey, custodyAcceptance(car, to, era), proof); err != nil {
		return fmt.Errorf("the custody proof does not verify against --new-custody-key for %s to %s at era %d: check the key for typos, and that the proof was made for this car, controller and era", car, to, era)
	}
	return nil
}

// verifyCustodyProofV2 checks that proof is newKey's acceptance v2 of car
// going to to at era, by kind, under commitment. The caller passes the era
// the kind names (custodyAcceptanceV2): the current era for a move, the next
// for a transfer.
func verifyCustodyProofV2(newKey, proof, car, to string, era uint64, kind, commitment string) error {
	if proof == "" {
		return errors.New("no custody proof: the new controller's acceptance v2, signed with the new custody key (dimocli custody-proof --commitment or --opening-file makes it)")
	}
	if err := dimocrypto.VerifyWithDIDKey(newKey, custodyAcceptanceV2(car, to, era, kind, commitment), proof); err != nil {
		return fmt.Errorf("the custody proof does not verify as acceptance v2 against the new custody key for %s to %s at era %d, kind %s, commitment %s: check the key for typos, and that the proof was made for this car, controller, era, kind and commitment", car, to, era, kind, commitment)
	}
	return nil
}

// resolveController refuses a new controller of record the directory does not
// hold, or holds deactivated.
func resolveController(ctx context.Context, c *client.Client, to string) error {
	_, err := c.Resolve(ctx, to)
	switch {
	case errors.Is(err, client.ErrNotFound):
		return fmt.Errorf("--to %s is not in the directory", to)
	case errors.Is(err, client.ErrGone):
		return fmt.Errorf("--to %s is deactivated in the directory", to)
	case err != nil:
		return fmt.Errorf("resolving --to %s: %w", to, err)
	}
	return nil
}

// executeCustodyProof signs text, an acceptance of car (custodyAcceptance or
// custodyAcceptanceV2), with the key in the keystore-format file at path,
// P-256 or secp256k1, making a new P-256 key for car there first when
// generate is set (never over an existing file). It returns the key's did:key
// and the proof.
func executeCustodyProof(path string, generate bool, car string, text []byte) (string, string, error) {
	var s *fileSigner
	if generate {
		if _, err := os.Stat(path); err == nil {
			return "", "", fmt.Errorf("%s exists; --generate never overwrites a key", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", "", err
		}
		key, _, err := newKey()
		if err != nil {
			return "", "", err
		}
		if err := writeKey(path, car, key); err != nil {
			return "", "", err
		}
		if s, err = newFileSigner(key); err != nil {
			return "", "", err
		}
	} else {
		var err error
		if s, err = readSigner(path); err != nil {
			return "", "", err
		}
	}
	proof, err := s.Sign(context.Background(), text)
	if err != nil {
		return "", "", err
	}
	return s.DIDKey(), proof, nil
}

// custodyRequest is what custody-proof signs. Era nil reads it from the
// directory: the car's current era for a move, the next for a transfer. With
// neither Commitment nor OpeningFile the proof is v1, for a transfer only.
type custodyRequest struct {
	Car, To string
	Era     *uint64
	// Kind is custodyKindTransfer (the default when empty) or custodyKindMove.
	Kind string
	// Commitment is the new controller's control commitment for the era,
	// made elsewhere (the SDK); the proof is v2 over it.
	Commitment string
	// OpeningFile, instead of Commitment, makes the new controller's opening
	// for To at the era and writes it there (0600, never over a file); the
	// proof is v2 over its commitment.
	OpeningFile string
	KeyFile     string
	Generate    bool
}

// custodyProofResult is a signed acceptance: the custody key, the proof, the
// era it is for and, for v2, the commitment it binds.
type custodyProofResult struct {
	Key, Proof string
	Era        uint64
	Commitment string
}

// makeCustodyProof is the new controller's half of a transfer or a move: it
// signs the acceptance r asks for with the key in r.KeyFile. Every flag is
// checked, and the era read, before a key or an opening file is written.
func makeCustodyProof(ctx context.Context, c *client.Client, r custodyRequest) (*custodyProofResult, error) {
	kind := r.Kind
	if kind == "" {
		kind = custodyKindTransfer
	}
	if kind != custodyKindTransfer && kind != custodyKindMove {
		return nil, fmt.Errorf("--kind must be %s or %s", custodyKindTransfer, custodyKindMove)
	}
	if r.Commitment != "" && r.OpeningFile != "" {
		return nil, errors.New("--commitment and --opening-file are mutually exclusive: --opening-file makes the commitment")
	}
	if r.Commitment != "" {
		if err := control.ValidateFormat(r.Commitment); err != nil {
			return nil, fmt.Errorf("--commitment: %w", err)
		}
	}
	v2 := r.Commitment != "" || r.OpeningFile != ""
	if kind == custodyKindMove && !v2 {
		return nil, errors.New("--kind move signs acceptance v2, which binds the new controller's commitment: give --commitment, or --opening-file to make one")
	}
	if r.OpeningFile != "" {
		if err := refuseExisting(r.OpeningFile, "--opening-file never overwrites an opening"); err != nil {
			return nil, err
		}
	}
	if r.Generate {
		if err := refuseExisting(r.KeyFile, "--generate never overwrites a key"); err != nil {
			return nil, err
		}
	}

	var era uint64
	if r.Era != nil {
		era = *r.Era
	} else {
		cur, err := currentEra(ctx, c, r.Car)
		if err != nil {
			return nil, err
		}
		era = cur.Number
		if kind == custodyKindTransfer {
			era++
		}
	}

	commitment := r.Commitment
	var opening control.Opening
	if r.OpeningFile != "" {
		var err error
		if opening, commitment, err = newCommitment(r.To, era, false); err != nil {
			return nil, fmt.Errorf("creating control commitment: %w", err)
		}
	}
	text := custodyAcceptance(r.Car, r.To, era)
	if v2 {
		text = custodyAcceptanceV2(r.Car, r.To, era, kind, commitment)
	}
	key, proof, err := executeCustodyProof(r.KeyFile, r.Generate, r.Car, text)
	if err != nil {
		return nil, err
	}
	if r.OpeningFile != "" {
		if err := writeOpening(r.OpeningFile, opening); err != nil {
			return nil, err
		}
	}
	return &custodyProofResult{Key: key, Proof: proof, Era: era, Commitment: commitment}, nil
}

// refuseExisting fails with msg when path exists.
func refuseExisting(path, msg string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s exists; %s", path, msg)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// writeOpening writes o to path as SaveOpening does into the keystore, 0600,
// failing if the file exists.
func writeOpening(path string, o control.Opening) error {
	data, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal opening: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("write opening file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write opening file: %w", err)
	}
	return f.Close()
}

// runCustodyProof is the new controller's half of a transfer or a move: it
// prints the custody key and its acceptance, and the seller's (or the old
// account's) command that takes them.
func runCustodyProof(args []string) {
	fs := flag.NewFlagSet("custody-proof", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "directory server URL, to read the car's era when --era is not given")
	car := fs.String("car", "", "controlled DID being handed over (required)")
	to := fs.String("to", "", "new controller of record DID, as the seller will pass it (required)")
	eraFlag := fs.String("era", "", "era the commitment opens; default the car's current era for --kind move, plus one for a transfer")
	kind := fs.String("kind", custodyKindTransfer, "what is accepted: transfer (a sale, a new era) or move (between your own accounts, the same era); move needs --commitment or --opening-file")
	commitment := fs.String("commitment", "", "your control commitment for the era, made elsewhere: signs acceptance v2, which binds it, and you keep the opening")
	openingFile := fs.String("opening-file", "", "make your control opening for --to at the era, write it here (0600, never overwrites) and sign acceptance v2 over its commitment")
	keyFile := fs.String("key-file", "", "keystore-format key file holding the new custody key (required)")
	generate := fs.Bool("generate", false, "make a new P-256 custody key at --key-file (0600); never overwrites")
	fs.Parse(args)

	if *car == "" || *to == "" || *keyFile == "" {
		fmt.Fprintln(os.Stderr, "Error: --car, --to and --key-file are required")
		os.Exit(1)
	}
	if !did.IsValidDID(*car) || !did.IsValidDID(*to) {
		fmt.Fprintln(os.Stderr, "Error: --car and --to must be DIDs")
		os.Exit(1)
	}
	req := custodyRequest{Car: *car, To: *to, Kind: *kind, Commitment: *commitment, OpeningFile: *openingFile, KeyFile: *keyFile, Generate: *generate}
	if *eraFlag != "" {
		n, err := strconv.ParseUint(*eraFlag, 10, 64)
		if err != nil {
			fatal(fmt.Errorf("--era must be a non-negative integer"))
		}
		req.Era = &n
	}
	c := newDirectory(*server)
	r, err := makeCustodyProof(context.Background(), c, req)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("New custody key: %s\n", r.Key)
	fmt.Printf("Custody proof: %s\n", r.Proof)
	switch {
	case r.Commitment == "":
		fmt.Printf("For era %d. The seller runs:\n  dimocli transfer --did %s --to %s --new-custody-key %s --new-custody-proof %s\n", r.Era, *car, *to, r.Key, r.Proof)
	case *kind == custodyKindMove:
		fmt.Printf("Commitment: %s\n", r.Commitment)
		fmt.Printf("For era %d, kept. The old account runs:\n  dimocli move --car %s --to %s --new-custody-key %s --proof %s --commitment %s\n", r.Era, *car, *to, r.Key, r.Proof, r.Commitment)
	default:
		fmt.Printf("Commitment: %s\n", r.Commitment)
		fmt.Printf("For era %d. The seller runs:\n  dimocli transfer --did %s --to %s --new-custody-key %s --new-custody-proof %s --commitment %s [--erasable]\n", r.Era, *car, *to, r.Key, r.Proof, r.Commitment)
	}
	if *openingFile != "" {
		fmt.Printf("Your opening is in %s: commit it to your repository (network.dimo.org.vehicleControl).\n", *openingFile)
	}
	fmt.Print(afterTakeover(*car, *keyFile, *openingFile))
}

// afterTakeover says where the commands that work with the keystore look for the custody
// key of car and its opening. Nothing is put there before the car is the new controller's:
// on a machine that both use, the old key is there, and has to sign first.
func afterTakeover(car, keyFile, openingFile string) string {
	out := "Once the car is yours, dimocli grant, relay connect and delete need this in place:\n"
	line := func(from, to string) {
		if from != to {
			out += fmt.Sprintf("  cp %q %q\n", from, to)
		}
	}
	line(keyFile, keyFilePath(car))
	if openingFile == "" {
		return out + fmt.Sprintf("and your control opening in %s: whoever made it has it.\n", openingFilePath(car))
	}
	line(openingFile, openingFilePath(car))
	return out
}
