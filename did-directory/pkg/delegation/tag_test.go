package delegation

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// AuthorizeTag answers for a delegation over a tag with no vehicle named: the
// checks Authorize makes that do not depend on one.
func TestAuthorizeTag(t *testing.T) {
	r, e, u := avisFleet(t)
	read := []string{"telemetry:read", "location:precise"}

	st, err := e.AuthorizeTag(ctx, u, fordCredit, "", flTag, append([]string{"command:unlock", "raw:read"}, read...), day(10))
	require.NoError(t, err)
	assert.Equal(t, flTag, st.Tag)
	assert.Equal(t, read, st.Abilities, "only what was asked for, is granted, and reads data")
	assert.Equal(t, []string{u}, st.Chain)

	_, err = e.AuthorizeTag(ctx, u, fordCredit, "", flTag, []string{"command:unlock"}, day(10))
	assert.ErrorIs(t, err, ErrNotCovered, "a live ability is exercised one vehicle at a time")
	_, err = e.AuthorizeTag(ctx, u, fordCredit, "", flTag, []string{"raw:read"}, day(10))
	assert.ErrorIs(t, err, ErrNotCovered, "an ability the delegation does not give")
	_, err = e.AuthorizeTag(ctx, u, fordCredit, "", flTag+"-other", read, day(10))
	assert.ErrorIs(t, err, ErrNotCovered, "another tag than the delegation covers")
	_, err = e.AuthorizeTag(ctx, u, "did:dimo:stranger", "", flTag, read, day(10))
	assert.ErrorIs(t, err, ErrUnauthorized, "somebody who is not the recipient")

	// A member of the recipient needs a role that holds the abilities over
	// the tag, or over everything.
	r.role(fordCredit, fcAnalyst, Covers{Inherit: true}, []string{"location:precise"}, day(1))
	st, err = e.AuthorizeTag(ctx, u, fcAnalyst, "", flTag, []string{"location:precise"}, day(10))
	require.NoError(t, err)
	assert.Equal(t, []string{"location:precise"}, st.Abilities)
	_, err = e.AuthorizeTag(ctx, u, fcAnalyst, "", flTag, read, day(10))
	assert.ErrorIs(t, err, ErrUnauthorized, "the role lacks one of the abilities")

	r.records[u].Record.ClientAllowlist = []string{"fc-portal"}
	_, err = e.AuthorizeTag(ctx, u, fordCredit, "rogue-app", flTag, read, day(10))
	assert.ErrorIs(t, err, ErrClientNotAllowed)
	_, err = e.AuthorizeTag(ctx, u, fordCredit, "fc-portal", flTag, read, day(10))
	assert.NoError(t, err)
	r.records[u].Record.ClientAllowlist = nil

	// A grant over one vehicle is not a grant over a tag the vehicle is in.
	one := uri(avis, "one-car")
	r.put(one, delegation(avis, fordCredit, Covers{Vehicle: car}, "telemetry:read"), day(2))
	_, err = e.AuthorizeTag(ctx, one, fordCredit, "", flTag, read, day(10))
	assert.ErrorIs(t, err, ErrNotCovered)

	// A tag is its owner's to give.
	steal := uri(fordCredit, "steal")
	r.put(steal, delegation(fordCredit, insurer, Covers{Tag: flTag}, "telemetry:read"), day(2))
	_, err = e.AuthorizeTag(ctx, steal, insurer, "", flTag, read, day(10))
	assert.ErrorIs(t, err, ErrNotNarrowing)

	// Written by a member without the authority: refused as for a vehicle.
	r.records[u].Record.CreatedBy, r.records[u].CommittedBy = bob, bob
	_, err = e.AuthorizeTag(ctx, u, fordCredit, "", flTag, read, day(10))
	assert.ErrorContains(t, err, "lacked authority")
	r.records[u].Record.CreatedBy, r.records[u].CommittedBy = "", ""

	r.records[u].Tombstone = &Tombstone{At: day(5), By: avis}
	_, err = e.AuthorizeTag(ctx, u, fordCredit, "", flTag, read, day(10))
	assert.ErrorIs(t, err, ErrRevoked)
	_, err = e.AuthorizeTag(ctx, u, fordCredit, "", flTag, read, day(4))
	assert.NoError(t, err, "before the revocation it stood")
}
