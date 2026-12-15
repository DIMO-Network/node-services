package app

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// redirectVectors is testdata/redirect_uris.json, shared verbatim with the
// accounts SDK: both must give the same answer for every case.
type redirectVectors struct {
	Accept    []string `json:"accept"`
	Refuse    []string `json:"refuse"`
	Generated []struct {
		Name   string `json:"name"`
		Build  string `json:"build"`
		Expect string `json:"expect"`
	} `json:"generated"`
}

// generatedVectors builds the fixture's generated cases in Go, keyed by their
// name. The fixture's build text is documentation; it is never evaluated.
var generatedVectors = map[string]string{
	"513 bytes":         "https://fleet.example/" + strings.Repeat("a", 491),
	"512 bytes":         "https://fleet.example/" + strings.Repeat("a", 490),
	"host of 254 chars": "https://" + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 62) + "/",
	"host of 253 chars": "https://" + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61) + "/",
}

func TestValidateRedirectURI_SharedVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/redirect_uris.json")
	require.NoError(t, err)
	var v redirectVectors
	require.NoError(t, json.Unmarshal(raw, &v))
	require.NotEmpty(t, v.Accept)
	require.NotEmpty(t, v.Refuse)
	require.NotEmpty(t, v.Generated)

	for _, u := range v.Accept {
		t.Run(fmt.Sprintf("accept %q", u), func(t *testing.T) { assert.NoError(t, ValidateRedirectURI(u)) })
	}
	for _, u := range v.Refuse {
		t.Run(fmt.Sprintf("refuse %q", u), func(t *testing.T) { assert.Error(t, ValidateRedirectURI(u)) })
	}
	for _, g := range v.Generated {
		t.Run(g.Name, func(t *testing.T) {
			uri, ok := generatedVectors[g.Name]
			require.True(t, ok, "no Go builder for the generated case %q", g.Name)
			err := ValidateRedirectURI(uri)
			switch g.Expect {
			case "accept":
				assert.NoError(t, err)
			case "refuse":
				assert.Error(t, err)
			default:
				t.Fatalf("unknown expect %q", g.Expect)
			}
		})
	}
}
