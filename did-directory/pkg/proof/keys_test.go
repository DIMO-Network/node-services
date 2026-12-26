package proof

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rotate has the org's host sign from here on with a new #dimo_org key, as
// after `dimocli update --org-key`, and returns it as a did:key.
func (l *log) rotate() string {
	l.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(l.t, err)
	didKey, err := dimocrypto.EncodeDIDKey(&key.PublicKey)
	require.NoError(l.t, err)
	l.signer, l.key = keySigner{key: key}, didKey
	return didKey
}

// auditDirectory serves an org's operation log as the registry's
// /:did/log/audit does, and the vehicle's control state.
type auditDirectory struct {
	logs  map[string][]json.RawMessage
	state *control.State
}

func (d *auditDirectory) AuditLog(_ context.Context, didStr string) ([]json.RawMessage, error) {
	return d.logs[didStr], nil
}

func (d *auditDirectory) Control(context.Context, string) (*control.State, error) {
	return d.state, nil
}

// published is one audit entry: an operation the registry accepted at at,
// publishing orgKey as #dimo_org, or a tombstone when orgKey is "tombstone".
func published(t *testing.T, org, orgKey string, at time.Time) json.RawMessage {
	t.Helper()
	op := did.Operation{Type: did.OpTypeCreate, VerificationMethods: map[string]string{"signing": "did:key:zRoot"}}
	if orgKey == "tombstone" {
		op = did.Operation{Type: did.OpTypeTombstone}
	} else if orgKey != "" {
		op.VerificationMethods[OrgKeyID] = orgKey
	}
	raw, err := json.Marshal(map[string]any{"did": org, "cid": "bafy", "operation": op, "createdAt": at})
	require.NoError(t, err)
	return raw
}

// A proof whose commits span a rotation of #dimo_org verifies against the
// directory: each commit against the key in force when it was made (spec
// 2026-12-02 decision 42). Against today's key alone it does not.
func TestProofAcrossKeyRotation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old := f.log.key
	rotated := f.log.rotate()
	// After the rotation on day 3, the host commits under the new key: a
	// second member's role, which the grant's evaluation does not read.
	role := delegation.Record{
		Type: delegation.TypeRole, From: org, To: "did:dimo:staff2", Covers: delegation.Covers{Inherit: true},
		Abilities:  []string{"events:read"},
		Validity:   delegation.Window{From: tp(day(4))},
		Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(4),
	}
	f.log.commit(repo.OpCreate, delegation.CollectionRole, "staff2", role, "", day(4))
	p := roundTrip(t, f.proof)
	p.Commits = f.log.all

	dir := &auditDirectory{state: f.state, logs: map[string][]json.RawMessage{org: {
		published(t, org, old, day(1).Add(-time.Hour)),
		published(t, org, old, day(2).Add(time.Hour)), // an update that keeps the key
		published(t, org, rotated, day(3)),
	}}}
	anchors, err := DirectoryAnchors(ctx, dir, p)
	require.NoError(t, err)
	assert.Equal(t, repo.KeySchedule{
		{Key: old, From: day(1).Add(-time.Hour)},
		{Key: rotated, From: day(3)},
	}, anchors.Keys[org])

	cov, err := Verify(ctx, p, anchors)
	require.NoError(t, err)
	assert.Equal(t, []string{f.grant}, cov.Chain)

	_, err = Verify(ctx, p, Anchors{Keys: map[string]repo.KeySchedule{org: repo.SingleKey(rotated)}, Control: f.state})
	assert.ErrorIs(t, err, ErrInvalid, "today's key alone does not verify what the old key signed")

	// An update on day 3 that drops the key leaves none in force after it, so
	// the role committed on day 4 no longer verifies.
	dir.logs[org] = []json.RawMessage{published(t, org, old, day(1).Add(-time.Hour)), published(t, org, "", day(3))}
	anchors, err = DirectoryAnchors(ctx, dir, p)
	require.NoError(t, err)
	assert.Equal(t, repo.KeySchedule{{Key: old, From: day(1).Add(-time.Hour)}, {From: day(3)}}, anchors.Keys[org])
	_, err = Verify(ctx, p, anchors)
	assert.ErrorIs(t, err, ErrInvalid)

	// A deactivated org vouches for nothing, as before key schedules, when
	// resolving it answered 410.
	dir.logs[org] = []json.RawMessage{published(t, org, old, day(1).Add(-time.Hour)), published(t, org, "tombstone", day(20))}
	_, err = DirectoryAnchors(ctx, dir, p)
	assert.ErrorContains(t, err, "deactivated")

	// The org registered on its host, which signed its first commits, and
	// published the host's key only on day 2: the first key covers them.
	dir.logs[org] = []json.RawMessage{published(t, org, "", day(0)), published(t, org, old, day(2)), published(t, org, rotated, day(3))}
	anchors, err = DirectoryAnchors(ctx, dir, p)
	require.NoError(t, err)
	_, err = Verify(ctx, p, anchors)
	require.NoError(t, err)

	// An org that never published #dimo_org anchors nothing.
	dir.logs[org] = []json.RawMessage{published(t, org, "", day(1))}
	_, err = DirectoryAnchors(ctx, dir, p)
	assert.ErrorContains(t, err, "publishes no #dimo_org key")
}

// The operations in an audit log are decoded as the registry decodes them. A
// second spelling of a field would otherwise decide which key the org has.
func TestOrgKeysDecodesOperationsStrictly(t *testing.T) {
	ctx := context.Background()
	entry := published(t, org, "did:key:zHost", day(1))
	dir := &auditDirectory{logs: map[string][]json.RawMessage{org: {entry}}}
	keys, err := OrgKeys(ctx, dir, org)
	require.NoError(t, err)
	assert.Equal(t, repo.KeySchedule{{Key: "did:key:zHost", From: day(1)}}, keys)

	for name, extra := range map[string]string{
		"wrong case": `"VerificationMethods":{"dimo_org":"did:key:zOther"},"prev":`,
		"twice":      `"verificationMethods":{"dimo_org":"did:key:zOther"},"prev":`,
		"unknown":    `"later":1,"prev":`,
	} {
		dir.logs[org] = []json.RawMessage{entry, json.RawMessage(strings.Replace(string(entry), `"prev":`, extra, 1))}
		_, err = OrgKeys(ctx, dir, org)
		assert.ErrorIs(t, err, did.ErrUnknownField, name)
		assert.ErrorContains(t, err, "entry 1", name)
	}

	dir.logs[org] = []json.RawMessage{json.RawMessage(`{"createdAt":"2026-01-01T00:00:00Z"}`)}
	_, err = OrgKeys(ctx, dir, org)
	assert.ErrorContains(t, err, "entry 0", "an entry with no operation")
}

// A retired key can still sign a commit dated inside its own period, and the
// schedule accepts it: committedAt is the signer's word. What that buys is
// bounded by control, not by the key. The org rotates on day 3 and sells the
// car on day 10; whoever kept the old key forges, afterwards, a day-2 grant of
// the car to themselves. It verifies, and covers the org's own era only.
func TestRetiredKeyForgeryStopsAtControl(t *testing.T) {
	const thief = "did:dimo:thief"
	f := newFixture(t)
	ctx := context.Background()
	stolen, old := f.log.signer, f.log.key
	rotated := f.log.rotate()

	sold := *f.state
	sold.Eras = []control.Era{f.state.Eras[0], {Number: 1, Start: tp(day(10)), Commitment: "buyer"}}
	sold.Eras[0].End = tp(day(10))

	// A fork of the org's log at seq 3, chained onto the genuine opening and
	// role, which anyone who has seen a proof for this car holds.
	grant := delegation.Record{
		Type: delegation.TypeDelegation, From: org, To: thief, Covers: delegation.Covers{Vehicle: car},
		Abilities:  []string{"events:read"},
		DataWindow: delegation.Window{From: tp(day(1))},
		Validity:   delegation.Window{From: tp(day(2))},
		Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(2),
	}
	genuine := f.log.all[:2]
	c := repo.Committed{Commit: repo.Commit{
		DID: org, Seq: 3, Prev: genuine[1].CID, Rev: repo.NewTID(), Op: repo.OpCreate,
		Collection: delegation.CollectionDelegation, RKey: "thief", CommittedBy: staff, CommittedAt: day(2),
	}}
	raw, err := odrl.Marshal(&grant, c.URI())
	require.NoError(t, err)
	c.Record, err = repo.CanonicalRecord(raw)
	require.NoError(t, err)
	require.NoError(t, repo.Sign(ctx, stolen, &c.Commit))
	c.CID, err = c.Commit.CID()
	require.NoError(t, err)

	p := &Proof{
		Delegation: c.URI(), Vehicle: car, At: day(30),
		Keys:    map[string]string{org: old},
		Commits: append(append([]repo.Committed(nil), genuine...), c),
		Control: &sold,
		Parties: map[string]Party{org: {Kind: KindOrg, Operator: true}, thief: {Kind: KindOrg}},
	}
	dir := &auditDirectory{state: &sold, logs: map[string][]json.RawMessage{org: {
		published(t, org, old, day(1).Add(-time.Hour)),
		published(t, org, rotated, day(3)),
	}}}
	anchors, err := DirectoryAnchors(ctx, dir, p)
	require.NoError(t, err)

	cov, err := Evaluate(ctx, p, anchors)
	require.NoError(t, err, "the backdated forgery verifies")
	w := cov.Historical["events:read"]
	assert.True(t, w.Contains(day(9)), "the org's own era")
	assert.False(t, w.Contains(day(10)), "nothing of the buyer's")
	assert.Empty(t, cov.Live)

	// Dated after the rotation, the old key signs nothing that verifies.
	late := c
	late.CommittedAt, late.Sig = day(4), ""
	require.NoError(t, repo.Sign(ctx, stolen, &late.Commit))
	late.CID, err = late.Commit.CID()
	require.NoError(t, err)
	p.Commits[2] = late
	_, err = Evaluate(ctx, p, anchors)
	assert.ErrorIs(t, err, ErrInvalid)
}
