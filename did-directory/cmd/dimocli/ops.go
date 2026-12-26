package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"maps"
	"time"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
)

// signOpWith signs an unsigned operation through s and returns the signed
// operation (see operation.Sign).
func signOpWith(ctx context.Context, s opSigner, unsigned *did.UnsignedOperation) (*did.Operation, error) {
	return operation.Sign(ctx, s, unsigned)
}

// newKey generates a P-256 key and its did:key encoding.
func newKey() (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate key: %w", err)
	}
	didKey, err := dimocrypto.EncodeDIDKey(&key.PublicKey)
	if err != nil {
		return nil, "", fmt.Errorf("encode did:key: %w", err)
	}
	return key, didKey, nil
}

// newCommitment creates a fresh opening and commitment for controller at era.
// public marks the opening public (decision 47); it is not part of the commitment.
func newCommitment(controller string, era uint64, public bool) (control.Opening, string, error) {
	salt, err := control.NewSalt()
	if err != nil {
		return control.Opening{}, "", err
	}
	opening := control.Opening{Controller: controller, Era: era, Salt: salt, Public: public}
	commitment, err := control.Commit(opening)
	if err != nil {
		return control.Opening{}, "", err
	}
	return opening, commitment, nil
}

// currentEra returns the controlled DID's current era or an error if the DID is
// not controlled.
func currentEra(ctx context.Context, c *client.Client, didStr string) (*control.Era, error) {
	state, err := c.Control(ctx, didStr)
	if err != nil {
		return nil, err
	}
	cur := state.Current()
	if cur == nil {
		return nil, fmt.Errorf("%s is not a controlled DID", didStr)
	}
	return cur, nil
}

// withoutPriorEra returns a copy of services without the prior-era marker
// (control.PriorEraServiceID), nil for nil. The directory takes the marker
// only on a dimo_transfer, so every other operation that copies the head's
// services drops it: after an erasable sale the head is that transfer.
func withoutPriorEra(services map[string]did.Service) map[string]did.Service {
	if services == nil {
		return nil
	}
	out := maps.Clone(services)
	delete(out, control.PriorEraServiceID)
	return out
}

// effectiveAfter is the effectiveAt of an operation that must fall strictly
// after its era's start (a transfer, a move): now in whole seconds, RFC 3339
// UTC, or the first whole second after start when now is not past it yet.
func effectiveAfter(start *time.Time, now time.Time) string {
	at := now.UTC().Truncate(time.Second)
	if start != nil {
		if first := start.UTC().Truncate(time.Second).Add(time.Second); at.Before(first) {
			at = first
		}
	}
	return at.Format(time.RFC3339)
}

// publicOpeningUsage is the help text of --public-opening on create, transfer
// and revoke-since.
const publicOpeningUsage = "mark the control opening public, so the org feed carries it whole (decision 47)"
