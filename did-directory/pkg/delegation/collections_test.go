package delegation

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Times that Go parses and Postgres does not are refused when written.
func TestValidate_BoundsTimes(t *testing.T) {
	const org = "did:dimo:org"
	membership := func(joined, left string) error {
		var m MembershipRecord
		doc := `{"tag":"at://` + org + `/network.dimo.org.tag/t","vehicle":"did:dimo:car","joinedAt":"` + joined + `"`
		if left != "" {
			doc += `,"leftAt":"` + left + `"`
		}
		require.NoError(t, json.Unmarshal([]byte(doc+`}`), &m), "Go takes %s, %s", joined, left)
		return m.Validate(org)
	}
	custody := func(from, until string) error {
		var p CustodyPeriod
		require.NoError(t, json.Unmarshal([]byte(`{"vehicle":"did:dimo:car","holder":"did:dimo:h","from":"`+from+`","until":"`+until+`"}`), &p))
		return p.Validate()
	}
	for _, bad := range []string{"0000-01-01T00:00:00Z", "2020-01-01T00:00:00+20:00", "2020-01-01T00:00:00-16:00", "0001-01-01T00:00:00+10:00", "9999-12-31T23:00:00-10:00"} {
		assert.ErrorContains(t, membership(bad, ""), "joinedAt", bad)
		assert.ErrorContains(t, custody(bad, "9999-01-01T00:00:00Z"), "from", bad)
	}
	assert.ErrorContains(t, membership("2020-01-01T00:00:00Z", "9999-12-31T23:00:00-10:00"), "leftAt")
	assert.ErrorContains(t, custody("2020-01-01T00:00:00Z", "2021-01-01T00:00:00+23:00"), "until")
	assert.NoError(t, membership("2020-01-01T00:00:00+15:59", "2020-01-02T00:00:00-15:59"))
	assert.NoError(t, custody("2020-01-01T00:00:00Z", "9999-12-31T23:59:59Z"))
}
