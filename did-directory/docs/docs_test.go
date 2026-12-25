// Package docs_test keeps what the documents say of the code true.
package docs_test

import (
	"bytes"
	"cmp"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
	"github.com/multiformats/go-multibase"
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
	"ErrEntriesUnfit": operation.ErrEntriesUnfit,
	"ErrReceipt":      operation.ErrReceipt, "ErrReceiptRevoked": operation.ErrReceiptRevoked,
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

// hash64 is a hash as the log has it: SHA-256 in base64url without padding.
func hash64(data []byte) string {
	h := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// signedText is a block with what a key of the registry signs, for a record of the case
// that the line before it names: the text of a receipt, or the JSON of an entry.
var signedText = regexp.MustCompile("(?m)^.*`(pq-replay\\.json)#([^`]+)`.*\n\n```text\n((?:seq=|\\{\"n\":)(?s:.+?))```$")

// A verifier's author has only the document to learn from what a receipt and a root sign.
// So each block is the text itself: the signature in the vector verifies over it. The
// hashes are made here as the document says, from the text of the lines.
func TestTheSignedTextsAreTheVectors(t *testing.T) {
	var f struct {
		Keys map[string]struct {
			DIDKey string `json:"didKey"`
		} `json:"keys"`
	}
	raw, err := os.ReadFile(vectorsDir + "pq-replay.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &f))
	verify := func(key, domain, text, sig string) {
		t.Helper()
		pub, err := didkey.Decode(key)
		require.NoError(t, err)
		assert.NoError(t, pub.VerifyDomain(domain, []byte(text), sig), text)
	}
	receipt := regexp.MustCompile(`,"receipt":"[^"]*"\}$`)
	entryOf := func(line string) string {
		_, rest, ok := strings.Cut(line, `"entry":`)
		require.True(t, ok)
		entry, _, ok := strings.Cut(rest, `,"sigs":`)
		require.True(t, ok)
		return entry
	}

	var operations, entries, roots int
	for _, m := range signedText.FindAllStringSubmatch(integrators(t), -1) {
		var c struct {
			Lines []string `json:"lines"`
		}
		vector, ok := vectorCases(t, m[1])[m[2]]
		require.True(t, ok, "no such vector")
		require.NoError(t, json.Unmarshal(vector, &c))
		text := m[3]
		for i, line := range c.Lines {
			var l struct {
				Seq       int64  `json:"seq"`
				Receipt   string `json:"receipt"`
				Operation *struct {
					Sig string `json:"sig"`
				} `json:"operation"`
				Sigs []struct {
					Root string `json:"root"`
					Sig  string `json:"sig"`
				} `json:"sigs"`
			}
			require.NoError(t, json.Unmarshal([]byte(line), &l))
			switch {
			case strings.HasPrefix(text, fmt.Sprintf("seq=%d\n", l.Seq)):
				verify(f.Keys["PQ-R"].DIDKey, didkey.DomainReceipt, text, l.Receipt)
				if l.Operation == nil {
					entries++
					assert.Contains(t, text, "\nhash="+hash64([]byte(receipt.ReplaceAllString(line, "}")))+"\n")
					continue
				}
				operations++
				sig, err := base64.RawURLEncoding.DecodeString(l.Operation.Sig)
				require.NoError(t, err)
				assert.Contains(t, text, "\nsig="+hash64(sig)+"\n")
			case l.Operation == nil && entryOf(line)+"\n" == text:
				roots++
				for _, s := range l.Sigs {
					verify(s.Root, didkey.DomainRegistry, entryOf(line), s.Sig)
				}
				require.NotZero(t, i, "show one with a prev")
				assert.Contains(t, text, `"prev":"`+hash64([]byte(entryOf(c.Lines[i-1])))+`"`)
			}
		}
	}
	assert.Equal(t, []int{1, 1, 1}, []int{operations, entries, roots}, "blocks for an operation's receipt, an entry's and a root")
}

// cborOf writes a JSON value as the document says that an operation is written for its CID.
func cborOf(t *testing.T, v any) []byte {
	t.Helper()
	head := func(major byte, n int) []byte {
		switch {
		case n < 24:
			return []byte{major<<5 | byte(n)}
		case n < 1<<8:
			return []byte{major<<5 | 24, byte(n)}
		default:
			require.Less(t, n, 1<<16)
			return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
		}
	}
	switch v := v.(type) {
	case nil:
		return []byte{0xf6}
	case string:
		return append(head(3, len(v)), v...)
	case json.Number:
		n, err := strconv.Atoi(v.String())
		require.NoError(t, err)
		return head(0, n)
	case []any:
		out := head(4, len(v))
		for _, item := range v {
			out = append(out, cborOf(t, item)...)
		}
		return out
	case map[string]any:
		keys := slices.SortedFunc(maps.Keys(v), func(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b)) })
		out := head(5, len(v))
		for _, k := range keys {
			out = append(append(out, cborOf(t, k)...), cborOf(t, v[k])...)
		}
		return out
	default:
		t.Fatalf("an operation has no %T", v)
		return nil
	}
}

// The CID and the DID of every operation of the vectors, made as the document says and
// with nothing of this module.
func TestTheCIDIsMadeAsItSays(t *testing.T) {
	half := integrators(t)
	check := func(name string, op map[string]any, cid, d string) {
		delete(op, "sig")
		hash := sha256.Sum256(cborOf(t, op))
		b58, err := multibase.Encode(multibase.Base58BTC, append([]byte{0x12, 0x20}, hash[:]...))
		require.NoError(t, err)
		assert.Equal(t, "z"+cid, b58, name) // multibase says which base it is, and a CID does not
		if op["prev"] == nil {
			assert.Equal(t, d, "did:dimo:"+strings.ToLower(base32.StdEncoding.EncodeToString(hash[:]))[:24], name)
		}
	}
	decode := func(raw json.RawMessage) map[string]any {
		var op map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		require.NoError(t, dec.Decode(&op))
		return op
	}
	for name, raw := range vectorCases(t, "did-ops.json") {
		var c struct {
			Unsigned json.RawMessage `json:"unsigned"`
			CID      string          `json:"cid"`
			DID      string          `json:"did"`
		}
		require.NoError(t, json.Unmarshal(raw, &c))
		check(name, decode(c.Unsigned), c.CID, c.DID)
		if name == "genesis-wallet-only" {
			assert.Contains(t, half, "For `did-ops.json#"+name+"` they are `"+c.CID+"` and `"+c.DID+"`.")
		}
	}
	n := 0
	for name, raw := range vectorCases(t, "pq-ops.json") {
		var c struct {
			Log []struct {
				Op  json.RawMessage `json:"op"`
				CID string          `json:"cid"`
				DID string          `json:"did"`
			} `json:"log"`
		}
		require.NoError(t, json.Unmarshal(raw, &c))
		for _, r := range c.Log {
			if op := decode(r.Op); op["raw"] == nil { // not one that does not decode
				check(name, op, r.CID, r.DID)
				n++
			}
		}
	}
	assert.Greater(t, n, 200)
}

// didKeyRow is a row of the table that says how a did:key holds a key: the algorithm, the
// two bytes of the codec, and how long the public key after them is.
var didKeyRow = regexp.MustCompile("(?m)^\\| (ES256|ES256K|ML-DSA-65|ML-DSA-87) \\| `0x([0-9a-f]{2}) 0x([0-9a-f]{2})` \\| ([0-9,]+) bytes")

// The did:key of every key of the vectors, made as the document says. That of an ML-DSA key
// is made from its seed, and the commitment to one from what is in the did:key.
func TestADIDKeyIsMadeAsItSays(t *testing.T) {
	type form struct {
		codec []byte
		size  int
	}
	forms := map[string]form{}
	for _, m := range didKeyRow.FindAllStringSubmatch(integrators(t), -1) {
		codec, err := hex.DecodeString(m[2] + m[3])
		require.NoError(t, err)
		size, err := strconv.Atoi(strings.ReplaceAll(m[4], ",", ""))
		require.NoError(t, err)
		forms[m[1]] = form{codec, size}
	}
	require.Len(t, forms, 4)

	var f struct {
		Keys map[string]struct {
			Alg     string `json:"alg"`
			Private string `json:"private"`
			DIDKey  string `json:"didKey"`
		} `json:"keys"`
	}
	raw, err := os.ReadFile(vectorsDir + "pq-ops.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &f))
	bytesOf := func(didKey string) []byte {
		b58, ok := strings.CutPrefix(didKey, "did:key:")
		require.True(t, ok)
		base, held, err := multibase.Decode(b58)
		require.NoError(t, err)
		require.Equal(t, multibase.Encoding(multibase.Base58BTC), base)
		return held
	}
	seen := map[string]bool{}
	for name, k := range f.Keys {
		held := bytesOf(k.DIDKey)
		require.Len(t, held, 2+forms[k.Alg].size, name)
		assert.Equal(t, forms[k.Alg].codec, held[:2], name)
		seen[k.Alg] = true
		params, ok := map[string]mldsa.Parameters{"ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()}[k.Alg]
		if !ok {
			continue
		}
		seed, err := hex.DecodeString(k.Private)
		require.NoError(t, err)
		key, err := mldsa.NewPrivateKey(params, seed)
		require.NoError(t, err)
		b58, err := multibase.Encode(multibase.Base58BTC, append(slices.Clone(forms[k.Alg].codec), key.PublicKey().Bytes()...))
		require.NoError(t, err)
		assert.Equal(t, k.DIDKey, "did:key:"+b58, name)
	}
	assert.Len(t, seen, 4)

	var c struct {
		Log []struct {
			Op struct {
				PQCommits []string `json:"pqCommits"`
				PQReveal  *struct {
					Key  string `json:"key"`
					Salt string `json:"salt"`
				} `json:"pqReveal"`
			} `json:"op"`
		} `json:"log"`
	}
	require.NoError(t, json.Unmarshal(vectorCases(t, "pq-ops.json")["m/update-uncontrolled/K/r/post"], &c))
	reveal := c.Log[len(c.Log)-1].Op.PQReveal
	require.NotNil(t, reveal)
	salt, err := base64.RawURLEncoding.DecodeString(reveal.Salt)
	require.NoError(t, err)
	hash := sha256.Sum256(slices.Concat([]byte(pqcommit.Tag), bytesOf(reveal.Key), salt))
	commitment, err := multibase.Encode(multibase.Base58BTC, append([]byte{0x12, 0x20}, hash[:]...))
	require.NoError(t, err)
	assert.Contains(t, c.Log[len(c.Log)-2].Op.PQCommits, commitment)
}

// A verifier that wants every seq passes all the streams there are, so the document has to
// warn of it.
func TestNoStreamOfTheVectorsSkipsASeq(t *testing.T) {
	half := integrators(t)
	assert.Contains(t, half, "`seq` may skip numbers")
	assert.Contains(t, half, "A `seq` that skips numbers in the export is refused.")
	for name, raw := range vectorCases(t, "pq-replay.json") {
		var c struct {
			Lines []string `json:"lines"`
		}
		require.NoError(t, json.Unmarshal(raw, &c))
		for i, line := range c.Lines {
			var l struct {
				Seq int `json:"seq"`
			}
			require.NoError(t, json.Unmarshal([]byte(line), &l))
			assert.Equal(t, i+1, l.Seq, "%s skips a seq: take the warning out of the document", name)
		}
	}
}
