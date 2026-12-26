package did

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// decodable is an update with every field that holds an object, as text, so a
// test can misspell or repeat one key.
const decodable = `{"type":"plc_operation","rotationKeys":["k"],"verificationMethods":{"signing":"k"},` +
	`"alsoKnownAs":[],"services":{"dimo_org_host":{"type":"DimoOrgHost","endpoint":"https://h.example"}},` +
	`"pqCommits":["zQm"],"pqReveal":{"key":"k","salt":"s"},` +
	`"controlReveal":{"controller":"did:dimo:c","controllerHead":"Qm","era":18446744073709551615,"salt":"s"},` +
	`"prev":"cid","alg":"ES256","sig":"AA"}`

func TestDecodeOperation(t *testing.T) {
	op, err := DecodeOperation([]byte(decodable))
	require.NoError(t, err)
	assert.Equal(t, &Operation{
		Type: OpTypeCreate, RotationKeys: []string{"k"}, VerificationMethods: map[string]string{"signing": "k"},
		AlsoKnownAs: []string{}, Services: map[string]Service{"dimo_org_host": {Type: "DimoOrgHost", Endpoint: "https://h.example"}},
		PQCommits: []string{"zQm"}, PQReveal: &PQReveal{Key: "k", Salt: "s"},
		ControlReveal: &ControlReveal{Controller: "did:dimo:c", ControllerHead: "Qm", Era: 18446744073709551615, Salt: "s"},
		Prev:          ptr("cid"), Alg: "ES256", Sig: "AA",
	}, op)

	// Null and [] are different bytes to a signer, and stay different.
	op, err = DecodeOperation([]byte(`{"type":"plc_tombstone","rotationKeys":null,"alsoKnownAs":[]}`))
	require.NoError(t, err)
	assert.Nil(t, op.RotationKeys)
	assert.NotNil(t, op.AlsoKnownAs)
}

// encoding/json alone would accept every one of these: it would drop the
// field, match it whatever its case, or keep the last of the two.
func TestDecodeRefusesUnknownWrongCaseAndDuplicateKeys(t *testing.T) {
	for name, c := range map[string][2]string{
		"unknown (pqcommitments)":         {`"pqCommits"`, `"pqcommitments"`},
		"wrong case (PQCommits)":          {`"pqCommits"`, `"PQCommits"`},
		"two alg":                         {`"alg":"ES256"`, `"alg":"ES256","alg":"ES256"`},
		"alg and Alg":                     {`"alg":"ES256"`, `"alg":"ES256","Alg":"ES256K"`},
		"duplicate verification method":   {`"signing":"k"`, `"signing":"k","signing":"k2"`},
		"duplicate service":               {`"services":{`, `"services":{"dimo_org_host":{"type":"x","endpoint":"y"},`},
		"wrong case in a service":         {`"endpoint"`, `"Endpoint"`},
		"wrong case in pqReveal (Key)":    {`"pqReveal":{"key"`, `"pqReveal":{"Key"`},
		"unknown in controlReveal":        {`"era":`, `"number":`},
		"duplicate salt in controlReveal": {`"era":`, `"salt":"other","era":`},
		"a field of the export line":      {`"prev"`, `"cid":"c","prev"`},
	} {
		t.Run(name, func(t *testing.T) {
			text := strings.Replace(decodable, c[0], c[1], 1)
			require.NotEqual(t, decodable, text)
			var lenient Operation
			require.NoError(t, json.Unmarshal([]byte(text), &lenient), "the case must be one encoding/json lets through")

			op, err := DecodeOperation([]byte(text))
			assert.ErrorIs(t, err, ErrUnknownField)
			assert.Nil(t, op)
		})
	}

	// Not a field error, but refused all the same.
	op, err := DecodeOperation([]byte(decodable + `{}`))
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrUnknownField)
	assert.Nil(t, op)
}

// encoding/json decodes null into a zero Operation and reports nothing, so an
// export line without its operation would look like an empty one.
func TestDecodeRefusesWhatIsNoObject(t *testing.T) {
	for _, text := range []string{"null", " null\n", "[]", "[" + decodable + "]", `"plc_operation"`, "1", "true", "", " ", "{"} {
		op, err := DecodeOperation([]byte(text))
		assert.Error(t, err, "%q", text)
		assert.Nil(t, op, "%q", text)
	}
	op, err := DecodeOperation([]byte("\r\n\t " + decodable + "\n"))
	require.NoError(t, err)
	assert.Equal(t, OpTypeCreate, op.Type)
}
