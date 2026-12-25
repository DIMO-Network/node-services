// Package docs_test keeps what the documents say of the code true.
package docs_test

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const vectorsDir = "../testdata/vectors/"

// integrators returns the half of the post-quantum document that is for those who write
// a client, a service or a verifier.
func integrators(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("2026-12-24-post-quantum-registry.md")
	require.NoError(t, err)
	_, half, ok := strings.Cut(string(raw), "\n## For integrators\n")
	require.True(t, ok, "the document has no integrators' half")
	return half
}

// vectorCases are the cases of a vector file by name.
func vectorCases(t *testing.T, file string) map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(vectorsDir + file)
	require.NoError(t, err)
	var f struct {
		Cases []json.RawMessage `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &f))
	cases := map[string]json.RawMessage{}
	for _, c := range f.Cases {
		var named struct {
			Name string `json:"name"`
		}
		require.NoError(t, json.Unmarshal(c, &named))
		cases[named.Name] = c
	}
	return cases
}

// The document names a test vector as `file.json#case`.
var vectorName = regexp.MustCompile("`([a-z-]+\\.json)#([^`]+)`")

func TestTheVectorsThatAreNamedExist(t *testing.T) {
	named := vectorName.FindAllStringSubmatch(integrators(t), -1)
	require.NotEmpty(t, named)
	files := map[string]map[string]json.RawMessage{}
	for _, m := range named {
		if files[m[1]] == nil {
			files[m[1]] = vectorCases(t, m[1])
		}
		assert.Contains(t, files[m[1]], m[2], m[1])
	}
}

// An example is a json block after a line that names its vector. It shows some of the
// fields of the case's last operation, and cuts long texts off with three dots.
var example = regexp.MustCompile("(?m)^.*`([a-z-]+\\.json)#([^`]+)`.*\n\n```json\n((?s:.+?))```$")

func TestTheExamplesAreTheVectors(t *testing.T) {
	half := integrators(t)
	examples := example.FindAllStringSubmatch(half, -1)
	require.NotEmpty(t, examples)
	require.Len(t, examples, strings.Count(half, "```json"), "a json block has to follow a line that names its vector")
	for _, m := range examples {
		t.Run(m[2], func(t *testing.T) {
			var c struct {
				Log []struct {
					Op map[string]any `json:"op"`
				} `json:"log"`
			}
			raw, ok := vectorCases(t, m[1])[m[2]]
			require.True(t, ok, "no such vector")
			require.NoError(t, json.Unmarshal(raw, &c))
			require.NotEmpty(t, c.Log)
			var shown map[string]any
			require.NoError(t, json.Unmarshal([]byte(m[3]), &shown))
			require.NotEmpty(t, shown)
			op := c.Log[len(c.Log)-1].Op
			for field, v := range shown {
				require.Contains(t, op, field)
				assertShown(t, field, v, op[field])
			}
		})
	}
}

// assertShown checks that the document shows what is there, but for the ends of texts.
func assertShown(t *testing.T, at string, shown, is any) {
	t.Helper()
	switch s := shown.(type) {
	case string:
		if start, cut := strings.CutSuffix(s, "..."); cut {
			require.IsType(t, "", is, at)
			assert.Truef(t, strings.HasPrefix(is.(string), start), "%s: %v does not start with %s", at, is, start)
			return
		}
	case []any:
		if there, ok := is.([]any); ok && len(there) == len(s) {
			for i := range s {
				assertShown(t, at, s[i], there[i])
			}
			return
		}
	case map[string]any:
		if there, ok := is.(map[string]any); ok && len(there) == len(s) {
			for k := range s {
				require.Contains(t, there, k, at)
				assertShown(t, at+"."+k, s[k], there[k])
			}
			return
		}
	}
	assert.Equal(t, is, shown, at)
}

// sentinels are the errors of the registry's rules, by name. A client in another
// language has only their text to go by.
var sentinels = map[string]error{
	"ErrUnknownField": operation.ErrUnknownField, "ErrUnknownAlg": operation.ErrUnknownAlg, "ErrNonCanonical": operation.ErrNonCanonical,
	"ErrBadSignature": operation.ErrBadSignature, "ErrNetwork": operation.ErrNetwork, "ErrBadID": operation.ErrBadID,
	"ErrTombstoneState": operation.ErrTombstoneState, "ErrInvalidKey": operation.ErrInvalidKey,
	"ErrMixedRotationKeys": operation.ErrMixedRotationKeys, "ErrCommitOnLockedDID": operation.ErrCommitOnLockedDID,
	"ErrPQCommitOnControlled": operation.ErrPQCommitOnControlled, "ErrBadPQCommit": operation.ErrBadPQCommit,
	"ErrBadPQReveal": operation.ErrBadPQReveal, "ErrRevealOnGenesis": operation.ErrRevealOnGenesis,
	"ErrNothingToReveal": operation.ErrNothingToReveal, "ErrRevealMismatch": operation.ErrRevealMismatch,
	"ErrStaleControllerHead": operation.ErrStaleControllerHead, "ErrControllerNotLocked": operation.ErrControllerNotLocked,
	"ErrClassicalOnLocked": operation.ErrClassicalOnLocked, "ErrNoKeyForAlg": operation.ErrNoKeyForAlg,
	"ErrRevealBeforeSunset": operation.ErrRevealBeforeSunset, "ErrClassicalAfterSunset": operation.ErrClassicalAfterSunset,
	"ErrNoPQPath": operation.ErrNoPQPath, "ErrTransferKeepsKeys": operation.ErrTransferKeepsKeys,
	"ErrTooManyPQKeys": operation.ErrTooManyPQKeys, "ErrOperationTooLarge": operation.ErrOperationTooLarge,
	"ErrClassicalFrozen": operation.ErrClassicalFrozen, "ErrWriteGate": operation.ErrWriteGate,
	"ErrReceiptKeyNotInForce": operation.ErrReceiptKeyNotInForce, "ErrClockSkew": operation.ErrClockSkew,
	"ErrReceipt": operation.ErrReceipt, "ErrReceiptRevoked": operation.ErrReceiptRevoked,
	"ErrCreatedAtOrder": operation.ErrCreatedAtOrder, "ErrCreatedAtFormat": operation.ErrCreatedAtFormat,
	"ErrCreatedAtFuture": operation.ErrCreatedAtFuture, "ErrRegistryEntry": operation.ErrRegistryEntry,
	"ErrSunsetChange": operation.ErrSunsetChange,
	"ErrAlgMismatch":  didkey.ErrAlgMismatch,
}

func TestTheConstantsAreTheCodes(t *testing.T) {
	half := integrators(t)
	for name, domain := range map[string]string{
		"DomainOp": didkey.DomainOp, "DomainSignIn": didkey.DomainSignIn, "DomainRepo": didkey.DomainRepo,
		"DomainKeyProof": didkey.DomainKeyProof, "DomainCustody": didkey.DomainCustody, "DomainCheckpoint": didkey.DomainCheckpoint,
	} {
		assert.Contains(t, half, "| `"+domain+"` | `didkey."+name+"` |")
	}
	assert.Contains(t, half, "| `"+didkey.DomainReceipt+"`, `"+didkey.DomainRegistry+"` | `didkey.DomainReceipt`, `didkey.DomainRegistry` |")

	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	salt, err := pqcommit.DeriveSalt(seed, 0)
	require.NoError(t, err)
	assert.Contains(t, half, "salt 0 is `"+salt+"`")
	assert.Contains(t, half, "`SHA-256(\""+pqcommit.Tag+"\" |")
}

// A row of a table of errors begins with an error's name and its text.
var errorRow = regexp.MustCompile("(?m)^\\| `(Err[A-Za-z]+)` \\| `([^`]+)` \\|")

func TestTheErrorsAreAllThereWithTheirTexts(t *testing.T) {
	texts := map[string]string{}
	for _, m := range errorRow.FindAllStringSubmatch(integrators(t), -1) {
		assert.NotContains(t, texts, m[1], "two rows for one error")
		texts[m[1]] = m[2]
	}
	want := map[string]string{}
	for name, err := range sentinels {
		want[name] = err.Error()
	}
	assert.Equal(t, want, texts)
}
