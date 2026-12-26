package control

import (
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testOpening(t *testing.T) Opening {
	t.Helper()
	salt, err := NewSalt()
	require.NoError(t, err)
	return Opening{Controller: "did:dimo:avis", Era: 0, Salt: salt}
}

func TestCommitVerify(t *testing.T) {
	o := testOpening(t)
	c, err := Commit(o)
	require.NoError(t, err)
	require.NoError(t, ValidateFormat(c))
	assert.NoError(t, Verify(c, o))
}

func TestCommit_Deterministic(t *testing.T) {
	o := testOpening(t)
	a, err := Commit(o)
	require.NoError(t, err)
	b, err := Commit(o)
	require.NoError(t, err)
	assert.Equal(t, a, b)
}

func TestVerify_RejectsWrongFields(t *testing.T) {
	o := testOpening(t)
	c, err := Commit(o)
	require.NoError(t, err)

	wrongController := o
	wrongController.Controller = "did:dimo:hertz"
	assert.Error(t, Verify(c, wrongController))

	wrongEra := o
	wrongEra.Era = 1
	assert.Error(t, Verify(c, wrongEra))

	otherSalt, err := NewSalt()
	require.NoError(t, err)
	wrongSalt := o
	wrongSalt.Salt = otherSalt
	assert.Error(t, Verify(c, wrongSalt))
}

func TestCommit_LengthPrefixPreventsAmbiguity(t *testing.T) {
	salt, err := NewSalt()
	require.NoError(t, err)
	a, err := Commit(Opening{Controller: "did:dimo:a", Era: 0, Salt: salt})
	require.NoError(t, err)
	b, err := Commit(Opening{Controller: "did:dimo:a\x00", Era: 0, Salt: salt})
	require.NoError(t, err)
	assert.NotEqual(t, a, b)
}

func TestCommit_RejectsBadSalt(t *testing.T) {
	_, err := Commit(Opening{Controller: "a", Salt: "c2hvcnQ"})
	assert.ErrorContains(t, err, "salt must be")
}

func TestValidateFormat(t *testing.T) {
	assert.Error(t, ValidateFormat("did:dimo:avis"))
	assert.Error(t, ValidateFormat("sha256:not-base64!!"))
	assert.Error(t, ValidateFormat("sha256:AAAA"))
}

// A commitment and a salt have one encoding each: exactly 50 characters for a
// commitment, and nothing Go's decoder would forgive in either.
func TestValidateFormatCanonical(t *testing.T) {
	o := testOpening(t)
	o.Salt = strings.Repeat("A", 43) // 32 zero bytes
	c, err := Commit(o)
	require.NoError(t, err)
	require.Len(t, c, 50)
	require.NoError(t, ValidateFormat(c))

	zero := CommitmentPrefix + strings.Repeat("A", 43)
	require.NoError(t, ValidateFormat(zero))
	for name, s := range map[string]string{
		"non-zero spare bits":       zero[:49] + "B",
		"49 characters":             zero[:49],
		"51 characters":             zero + "A",
		"padding":                   zero + "=",
		"padding, 50 characters":    zero[:49] + "=",
		"line break":                zero[:20] + "\n" + zero[20:],
		"line break, 50 characters": zero[:20] + "\n" + zero[21:],
		"other prefix":              "SHA256:" + zero[len(CommitmentPrefix):],
		"no prefix, 50 characters":  strings.Repeat("A", 50),
		"empty":                     "",
	} {
		assert.ErrorIs(t, ValidateFormat(s), didkey.ErrNonCanonical, name)
	}

	for name, salt := range map[string]string{
		"non-zero spare bits": o.Salt[:42] + "B",
		"padding":             o.Salt + "=",
		"line break":          o.Salt[:10] + "\r\n" + o.Salt[10:],
	} {
		bad := o
		bad.Salt = salt
		_, err := Commit(bad)
		assert.ErrorIs(t, err, didkey.ErrNonCanonical, name)
		assert.ErrorIs(t, Verify(c, bad), didkey.ErrNonCanonical, name)
	}
}

func TestState_EraAt(t *testing.T) {
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	s := &State{Eras: []Era{
		{Number: 0, End: &t1},
		{Number: 1, Start: &t1, End: &t2},
		{Number: 2, Start: &t2},
	}}

	assert.Equal(t, uint64(0), s.EraAt(t1.Add(-time.Hour)).Number)
	assert.Equal(t, uint64(1), s.EraAt(t1).Number)
	assert.Equal(t, uint64(2), s.EraAt(t2.Add(time.Hour)).Number)
	assert.Equal(t, uint64(2), s.Current().Number)
	assert.Nil(t, (&State{}).Current())
}

func TestEra_Revoked(t *testing.T) {
	from := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(48 * time.Hour)
	e := &Era{Revocations: []Revocation{{From: from, To: to}}}

	assert.False(t, e.Revoked(from.Add(-time.Second)))
	assert.True(t, e.Revoked(from))
	assert.True(t, e.Revoked(to), "a grant racing the revocation fails closed")
	assert.False(t, e.Revoked(to.Add(time.Second)), "grants after the revocation was issued are valid again")
}

// Whether an opening may travel whole on the commit feed is the controller's
// choice, recorded on the opening; it is no part of what the commitment binds.
func TestCommit_IgnoresPublic(t *testing.T) {
	salt, err := NewSalt()
	require.NoError(t, err)
	private, err := Commit(Opening{Controller: "did:dimo:org", Era: 2, Salt: salt})
	require.NoError(t, err)
	public, err := Commit(Opening{Controller: "did:dimo:org", Era: 2, Salt: salt, Public: true})
	require.NoError(t, err)
	assert.Equal(t, private, public)
}

// EraHardDeleted reads HardDeletedFrom: an era is deleted when it starts at or
// after it, and every era is when it is nil (the walk reached the genesis
// era). An era the state does not hold is refused on a hard-deleted DID,
// whatever HardDeletedFrom says. Nothing is deleted on a DID that was not
// hard-deleted.
func TestEraHardDeleted(t *testing.T) {
	t1 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 9, 2, 0, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	eras := func() []Era {
		return []Era{
			{Number: 0, End: &t1},
			{Number: 1, Start: &t1, End: &t2},
			{Number: 2, Start: &t2, End: &t3},
		}
	}

	whole := &State{Eras: eras(), Deactivated: true, HardDeleted: true}
	for n := range uint64(3) {
		assert.True(t, whole.EraHardDeleted(n), "nil from deletes era %d", n)
	}

	from := t1
	atStart := &State{Eras: eras(), Deactivated: true, HardDeleted: true, HardDeletedFrom: &from}
	assert.False(t, atStart.EraHardDeleted(0), "the genesis era, open at the front, is before from")
	assert.True(t, atStart.EraHardDeleted(1), "the era that starts at from")
	assert.True(t, atStart.EraHardDeleted(2), "an era after from")
	assert.True(t, atStart.EraHardDeleted(3), "no such era: refused, as with a nil from")
	assert.True(t, whole.EraHardDeleted(3), "no such era, nil from")

	later := t2
	before := &State{Eras: eras(), Deactivated: true, HardDeleted: true, HardDeletedFrom: &later}
	assert.False(t, before.EraHardDeleted(0))
	assert.False(t, before.EraHardDeleted(1), "an era before from survives")
	assert.True(t, before.EraHardDeleted(2))
	assert.True(t, before.EraHardDeleted(9), "no such era")

	soft := &State{Eras: eras(), Deactivated: true}
	for n := range uint64(3) {
		assert.False(t, soft.EraHardDeleted(n), "not hard deleted: era %d", n)
	}
	assert.False(t, soft.EraHardDeleted(9), "not hard deleted: no such era")
	assert.False(t, (*State)(nil).EraHardDeleted(0))
}
