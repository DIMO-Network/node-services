package strictjson

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type inner struct {
	Key string `json:"key"`
	Era uint64 `json:"era,omitempty"`
}

type outer struct {
	Alg    string            `json:"alg"`
	List   []string          `json:"list,omitempty"`
	Map    map[string]string `json:"map"`
	Deep   map[string]inner  `json:"deep"`
	Ptr    *inner            `json:"ptr,omitempty"`
	Items  []inner           `json:"items"`
	Raw    json.RawMessage   `json:"raw"`
	Any    any               `json:"any"`
	Hidden string            `json:"-"`
	Plain  string
	secret string
}

func TestDecodeAccepts(t *testing.T) {
	var got outer
	require.NoError(t, Decode([]byte(`{
		"alg": "ES256", "list": ["a", "b"], "map": {"alg": "x", "Alg": "y"},
		"deep": {"one": {"key": "k", "era": 18446744073709551615}, "two": {"key": "k"}},
		"ptr": {"key": "p"}, "items": [{"key": "i"}, {"key": "i"}],
		"raw": {"any": {"key": [1, {"a": 1}, {"a": 1}]}}, "any": {"x": 1}, "Plain": "p"
	} `), &got))
	want := outer{
		Alg: "ES256", List: []string{"a", "b"}, Map: map[string]string{"alg": "x", "Alg": "y"},
		Deep: map[string]inner{"one": {Key: "k", Era: 18446744073709551615}, "two": {Key: "k"}},
		Ptr:  &inner{Key: "p"}, Items: []inner{{Key: "i"}, {Key: "i"}},
		Raw: json.RawMessage(`{"any": {"key": [1, {"a": 1}, {"a": 1}]}}`), Any: map[string]any{"x": 1.0}, Plain: "p",
		secret: "",
	}
	assert.Equal(t, want, got, "map keys are data: two that differ in case are two keys")

	// null and absent fields are encoding/json's business, not this package's.
	got = outer{}
	require.NoError(t, Decode([]byte(`{"map": null, "ptr": null, "items": null}`), &got))
	assert.Equal(t, outer{}, got)
}

func TestDecodeRefusesFields(t *testing.T) {
	for name, in := range map[string]string{
		"unknown":                               `{"algorithm": "x"}`,
		"wrong case":                            `{"Alg": "x"}`,
		"case folding (long s)":                 `{"li\u017ft": []}`,
		"duplicate":                             `{"alg": "x", "alg": "x"}`,
		"duplicate, one escaped":                `{"alg": "x", "\u0061lg": "x"}`,
		"two spellings":                         `{"alg": "x", "ALG": "x"}`,
		"the Go name":                           `{"Map": {}}`,
		"a field json ignores":                  `{"Hidden": "x"}`,
		"the ignored tag":                       `{"-": "x"}`,
		"an unexported field":                   `{"secret": "x"}`,
		"an untagged field's lowercase":         `{"plain": "x"}`,
		"unknown in a pointer":                  `{"ptr": {"salt": "x"}}`,
		"wrong case in a pointer":               `{"ptr": {"Key": "x"}}`,
		"duplicate in a pointer":                `{"ptr": {"key": "x", "key": "x"}}`,
		"unknown in a map's struct":             `{"deep": {"one": {"k": "x"}}}`,
		"wrong case in a list":                  `{"items": [{"key": "x"}, {"KEY": "x"}]}`,
		"duplicate map key":                     `{"map": {"a": "1", "a": "2"}}`,
		"duplicate map key of structs":          `{"deep": {"a": {"key": "1"}, "a": {"key": "1"}}}`,
		"duplicate in a raw message":            `{"raw": {"a": [{"b": 1, "b": 2}]}}`,
		"duplicate under any":                   `{"any": {"b": 1, "b": 2}}`,
		"duplicate where a string was expected": `{"alg": {"b": 1, "b": 2}}`,
		"invalid UTF-8 keys read as one":        "{\"map\": {\"\xff\": \"1\", \"\xfe\": \"2\"}}",
	} {
		t.Run(name, func(t *testing.T) {
			var got outer
			err := Decode([]byte(in), &got)
			assert.ErrorIs(t, err, ErrUnknownField)
			assert.Equal(t, outer{}, got, "nothing is decoded")
		})
	}
}

// These are not about field names, so they are plain errors.
func TestDecodeRefusesWhatEncodingJSONDoes(t *testing.T) {
	for name, in := range map[string]string{
		"empty":                    ``,
		"truncated":                `{"alg": "x"`,
		"trailing object":          `{"alg": "x"} {}`,
		"trailing text":            `{"alg": "x"}x`,
		"wrong type":               `{"alg": 1}`,
		"a list for the object":    `[]`,
		"nested past json's limit": strings.Repeat("[", 200_000) + strings.Repeat("]", 200_000),
	} {
		t.Run(name, func(t *testing.T) {
			var got outer
			err := Decode([]byte(in), &got)
			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrUnknownField)
		})
	}
}

// The body is the caller's and can be a quarter of a megabyte; the error goes
// into the answer and the log.
func TestDecodeErrorIsShort(t *testing.T) {
	var got outer
	err := Decode([]byte(`{"`+strings.Repeat("a", 100_000)+`": 1}`), &got)
	require.ErrorIs(t, err, ErrUnknownField)
	assert.Less(t, len(err.Error()), 200)
}
