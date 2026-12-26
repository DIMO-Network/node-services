package proof

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
)

// OrgKeyID is the verification method fragment that carries an org's commit
// signing key: <did>#dimo_org.
const OrgKeyID = "dimo_org"

// Directory is what DirectoryAnchors reads from the DID directory:
// pkg/client.Client satisfies it.
type Directory interface {
	AuditLog(ctx context.Context, did string) ([]json.RawMessage, error)
	Control(ctx context.Context, did string) (*control.State, error)
}

// DirectoryAnchors resolves the anchors for p from the directory: each org's
// #dimo_org keys over time, from its audit log, and the vehicle's era log. It
// is what a verifier who does not take the host's word for either uses. Each
// commit then verifies against the key the directory says was in force when
// it was made, so a proof stays valid across a rotation of #dimo_org.
func DirectoryAnchors(ctx context.Context, dir Directory, p *Proof) (Anchors, error) {
	a := Anchors{Keys: map[string]repo.KeySchedule{}}
	orgs := map[string]bool{}
	for i := range p.Commits {
		orgs[p.Commits[i].DID] = true
	}
	for org := range orgs {
		schedule, err := OrgKeys(ctx, dir, org)
		if err != nil {
			return Anchors{}, err
		}
		a.Keys[org] = schedule
	}
	state, err := dir.Control(ctx, p.Vehicle)
	if err != nil {
		return Anchors{}, fmt.Errorf("control state of %s: %w", p.Vehicle, err)
	}
	a.Control = state
	return a, nil
}

// AuditLog reads a DID's operation log from the directory, oldest first:
// pkg/client.Client satisfies it.
type AuditLog interface {
	AuditLog(ctx context.Context, did string) ([]json.RawMessage, error)
}

// OrgKeys returns org's #dimo_org keys over time, from its audit log in the
// directory. An org that never published one is an error.
func OrgKeys(ctx context.Context, dir AuditLog, org string) (repo.KeySchedule, error) {
	entries, err := dir.AuditLog(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("audit log of %s: %w", org, err)
	}
	schedule, deactivated, err := keySchedule(entries)
	if err != nil {
		return nil, fmt.Errorf("audit log of %s: %w", org, err)
	}
	if deactivated {
		// As before key schedules, when resolving the org answered 410.
		return nil, fmt.Errorf("%s is deactivated: it vouches for nothing", org)
	}
	if len(schedule) == 0 {
		return nil, fmt.Errorf("%s publishes no #%s key", org, OrgKeyID)
	}
	return schedule, nil
}

// OrgKey returns the #dimo_org key of a DID document as a did:key.
func OrgKey(doc *did.DIDDocument) (string, bool) {
	for _, vm := range doc.VerificationMethod {
		if strings.HasSuffix(vm.ID, "#"+OrgKeyID) && vm.PublicKeyMultibase != "" {
			return "did:key:" + vm.PublicKeyMultibase, true
		}
	}
	return "", false
}

// keySchedule reads an org's #dimo_org keys over time from its audit log, the
// registry's GET /:did/log/audit, oldest first. Every operation carries the
// whole DID state, so the key after each is the one it names. A period starts
// when the registry accepted the operation that changed the key; a tombstone,
// or an operation that drops the key, starts a period with none in force. An
// operation that does not decode (did.DecodeOperation) fails the whole log.
//
// deactivated reports that the last operation is a tombstone.
func keySchedule(entries []json.RawMessage) (s repo.KeySchedule, deactivated bool, err error) {
	for i, raw := range entries {
		var e struct {
			Operation json.RawMessage `json:"operation"`
			CreatedAt time.Time       `json:"createdAt"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, false, fmt.Errorf("entry %d: %w", i, err)
		}
		op, err := did.DecodeOperation(e.Operation)
		if err != nil {
			return nil, false, fmt.Errorf("entry %d: %w", i, err)
		}
		deactivated = op.IsTombstone()
		key := ""
		if !deactivated {
			key = op.VerificationMethods[OrgKeyID]
		}
		switch n := len(s); {
		case n == 0 && key == "":
			// Nothing published yet.
		case n > 0 && s[n-1].Key == key:
			// An update that keeps the key.
		default:
			s = append(s, repo.KeyPeriod{Key: key, From: e.CreatedAt})
		}
	}
	return s, deactivated, nil
}
