package orgfeed

import (
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubjects(t *testing.T) {
	c := &repo.Committed{Commit: repo.Commit{DID: org, Seq: 7, Collection: "network.dimo.delegation"}}
	s, err := Subject("dimo-cloud", c)
	require.NoError(t, err)
	assert.Equal(t, "coverage.dimo-cloud.aaaaaaaaaaaaaaaaaaaaaaaa.network.dimo.delegation", s)
	cid, err := c.Commit.CID()
	require.NoError(t, err)
	assert.Equal(t, cid, MsgID(c))
	c.CID = "bafyserved"
	assert.Equal(t, "bafyserved", MsgID(c))

	f, err := OrgSubjects(org)
	require.NoError(t, err)
	assert.Equal(t, "coverage.*.aaaaaaaaaaaaaaaaaaaaaaaa.>", f)

	h, err := HostSubjects("acme-fleet")
	require.NoError(t, err)
	assert.Equal(t, "coverage.acme-fleet.>", h)

	o, err := SubjectOrg(s)
	require.NoError(t, err)
	assert.Equal(t, org, o)

	// A host ID is one subject token: a wildcard, a dot or a space in it would
	// widen what the host's account may publish.
	for _, bad := range []string{"", "a.b", "*", ">", "a b", "UPPER", "x/y"} {
		_, err := HostSubjects(bad)
		assert.Error(t, err, bad)
	}
	for _, bad := range []string{"did:web:example.com", "did:dimo:", "did:dimo:a.b", "did:dimo:*"} {
		_, err := OrgSubjects(bad)
		assert.Error(t, err, bad)
	}
	_, err = Subject("h", &repo.Committed{Commit: repo.Commit{DID: org, Collection: "a..b"}})
	assert.Error(t, err)
	_, err = Subject("h", &repo.Committed{Commit: repo.Commit{DID: org, Collection: "a.>"}})
	assert.Error(t, err)
	for _, bad := range []string{"coverage.h", "other.h.aaaaaaaaaaaaaaaaaaaaaaaa.c", "coverage.h.aaaaaaaaaaaaaaaaaaaaaaaa", "coverage.h.a*.c"} {
		_, err := SubjectOrg(bad)
		assert.Error(t, err, bad)
	}
}
