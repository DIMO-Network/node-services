package app

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateAppName(t *testing.T) {
	ok := map[string]string{
		"plain":            "Fleet Example",
		"one character":    "A",
		"64 code points":   strings.Repeat("a", 64),
		"64 multibyte":     strings.Repeat("é", 64),
		"non-latin":        "Флот 車",
		"inner whitespace": "a  b",
		"emoji":            "Road 🚗",
	}
	for name, v := range ok {
		t.Run("accepts "+name, func(t *testing.T) { assert.NoError(t, ValidateAppName(v)) })
	}
	bad := map[string]string{
		"empty":               "",
		"65 code points":      strings.Repeat("a", 65),
		"leading space":       " Fleet",
		"trailing space":      "Fleet ",
		"trailing newline":    "Fleet\n",
		"trailing nbsp":       "Fleet ",
		"invalid utf-8":       "Fleet\xff",
		"bidi override":       "Fleet\u202eExample",
		"bidi isolate":        "Fleet\u2066Example",
		"zero-width space":    "Fleet\u200bExample",
		"zero-width joiner":   "Fleet\u200dExample",
		"byte order mark":     string(rune(0xFEFF)) + "Fleet",
		"NUL":                 "Fleet\x00",
		"tab inside":          "Fleet\tExample",
		"line separator":      "Fleet Example",
		"paragraph separator": "Fleet Example",
		"soft hyphen":         "Fleet\u00adExample",
	}
	for name, v := range bad {
		t.Run("refuses "+name, func(t *testing.T) { assert.Error(t, ValidateAppName(v)) })
	}
}

// The rules added after review (spec §1): a letter or a number somewhere, no
// mark first, at most four marks in a row, and none of the blank-looking
// fillers. The SDK's validateAppName must agree on every case.
func TestValidateAppName_BlankAndMarkRules(t *testing.T) {
	bad := map[string]string{
		"lone U+3164 Hangul filler":           "\u3164",
		"lone U+2800 blank Braille":           "\u2800",
		"lone U+115F Hangul choseong filler":  "\u115f",
		"lone U+1160 Hangul jungseong filler": "\u1160",
		"lone U+FFA0 halfwidth Hangul filler": "\uffa0",
		"a filler inside a name":              "Fleet\u3164Example",
		"blank Braille after a name":          "Fleet\u2800",
		"lone U+0301 combining acute":         "\u0301",
		"lone U+034F grapheme joiner":         "\u034f",
		"lone U+17B4 Khmer vowel":             "\u17b4",
		"a mark first":                        "\u0301Fleet",
		"a then 63 combining acutes":          "a" + strings.Repeat("\u0301", 63),
		"five marks in a row":                 "a" + strings.Repeat("\u0301", 5),
		"no letter or number":                 "!!!",
		"emoji only":                          "\U0001F697",
	}
	for name, v := range bad {
		t.Run("refuses "+name, func(t *testing.T) { assert.Error(t, ValidateAppName(v)) })
	}
	ok := map[string]string{
		"Vietnamese, two marks on one letter": "Vie\u0323\u0302t Nam",
		"Devanagari क्ष":                      "\u0915\u094d\u0937",
		"Fleet 42":                            "Fleet 42",
		"four marks in a row":                 "a" + strings.Repeat("\u0301", 4),
		"a number alone":                      "42",
		"a letter after punctuation":          "!a",
	}
	for name, v := range ok {
		t.Run("accepts "+name, func(t *testing.T) { assert.NoError(t, ValidateAppName(v)) })
	}
}

func TestValidateRedirectURI(t *testing.T) {
	ok := []string{
		"https://fleet.example/cb",
		"https://fleet.example",
		"https://fleet.example:8443/a/b?x=1&y=2",
		"https://fleet.example/cb?next=%2Fhome",
		"http://localhost:8787/cb",
		"http://localhost/cb",
		"http://127.0.0.1:3000/cb",
		"http://127.0.0.1/cb",
		"http://[::1]:3000/cb",
		"http://[::1]/cb",
		"https://localhost/cb",
		"https://fleet.example/" + strings.Repeat("a", 512-len("https://fleet.example/")),
	}
	for _, v := range ok {
		t.Run("accepts "+v, func(t *testing.T) { assert.NoError(t, ValidateRedirectURI(v)) })
	}
	bad := map[string]string{
		"empty":                   "",
		"http on a public host":   "http://example.com/cb",
		"http on a lookalike":     "http://localhost.example.com/cb",
		"http on 127.0.0.2":       "http://127.0.0.2/cb",
		"http on 0.0.0.0":         "http://0.0.0.0/cb",
		"http on a localhost sub": "http://a.localhost/cb",
		"fragment":                "https://fleet.example/cb#frag",
		"empty fragment":          "https://fleet.example/cb#",
		"userinfo":                "https://user:pw@fleet.example/cb",
		"user only":               "https://user@fleet.example/cb",
		"empty userinfo":          "https://@fleet.example/cb",
		"userinfo disguise":       "https://fleet.example@evil.example/cb",
		"relative":                "/cb",
		"no scheme":               "fleet.example/cb",
		"no host":                 "https:///cb",
		"opaque":                  "https:fleet.example",
		"custom scheme":           "com.fleet.app://cb",
		"ftp":                     "ftp://fleet.example/cb",
		"javascript":              "javascript:alert(1)",
		"upper-case scheme":       "HTTPS://fleet.example/cb",
		"space":                   "https://fleet.example/a b",
		"newline":                 "https://fleet.example/cb\n",
		"backslash":               "https://fleet.example\\@evil.example/cb",
		"non-ascii":               "https://fleet.example/é",
		"513 bytes":               "https://fleet.example/" + strings.Repeat("a", 513-len("https://fleet.example/")),
		"bad port":                "https://fleet.example:abc/cb",
	}
	for name, v := range bad {
		t.Run("refuses "+name, func(t *testing.T) { assert.Error(t, ValidateRedirectURI(v), v) })
	}
}

func svc(id, typ, endpoint string) Service { return Service{ID: id, Type: typ, Endpoint: endpoint} }

func TestValidateServices(t *testing.T) {
	name := svc("dimo_app", "DimoApp", "Fleet Example")
	r1 := svc("dimo_redirect_1", "DimoRedirectUri", "https://fleet.example/cb")
	r2 := svc("dimo_redirect_2", "DimoRedirectUri", "http://localhost:8787/cb")
	other := svc("dimo_org_host", "DimoOrgHost", "https://orghost.example")

	assert.NoError(t, ValidateServices(nil, false))
	assert.NoError(t, ValidateServices([]Service{other}, false), "other services are not this package's business")
	assert.NoError(t, ValidateServices([]Service{name}, false), "a name with no redirects")
	assert.NoError(t, ValidateServices([]Service{name, r1, r2, other}, false))
	assert.NoError(t, ValidateServices([]Service{other}, true), "a controlled DID may carry other services")

	var ten []Service
	ten = append(ten, name)
	for i := 1; i <= 10; i++ {
		ten = append(ten, svc(fmt.Sprintf("dimo_redirect_%d", i), "DimoRedirectUri", fmt.Sprintf("https://fleet.example/%d", i)))
	}
	assert.NoError(t, ValidateServices(ten, false), "ten redirects")

	bad := map[string]struct {
		in         []Service
		controlled bool
	}{
		"app on a controlled DID":       {[]Service{name}, true},
		"redirect on a controlled DID":  {[]Service{name, r1}, true},
		"redirect alone on a car":       {[]Service{r1}, true},
		"redirect with no dimo_app":     {[]Service{r1}, false},
		"eleventh redirect":             {append(append([]Service{}, ten...), svc("dimo_redirect_11", "DimoRedirectUri", "https://fleet.example/11")), false},
		"redirect id zero":              {[]Service{name, svc("dimo_redirect_0", "DimoRedirectUri", "https://fleet.example/0")}, false},
		"redirect id with a zero":       {[]Service{name, svc("dimo_redirect_01", "DimoRedirectUri", "https://fleet.example/0")}, false},
		"duplicate endpoint":            {[]Service{name, r1, svc("dimo_redirect_2", "DimoRedirectUri", r1.Endpoint)}, false},
		"dimo_app with the wrong type":  {[]Service{svc("dimo_app", "DimoRedirectUri", "Fleet")}, false},
		"DimoApp under another id":      {[]Service{name, svc("other", "DimoApp", "Second")}, false},
		"redirect type under a bad id":  {[]Service{name, svc("callback", "DimoRedirectUri", "https://fleet.example/cb")}, false},
		"redirect id with another type": {[]Service{name, svc("dimo_redirect_3", "Other", "https://fleet.example/cb")}, false},
		"bad name":                      {[]Service{svc("dimo_app", "DimoApp", "Fleet\u202e")}, false},
		"empty name":                    {[]Service{svc("dimo_app", "DimoApp", "")}, false},
		"bad redirect":                  {[]Service{name, svc("dimo_redirect_1", "DimoRedirectUri", "http://example.com/cb")}, false},
	}
	for label, c := range bad {
		t.Run("refuses "+label, func(t *testing.T) { assert.Error(t, ValidateServices(c.in, c.controlled)) })
	}
}

func TestReadProfile(t *testing.T) {
	p, err := ReadProfile([]Service{svc("#dimo_org_host", "DimoOrgHost", "https://h.example")}, false)
	require.NoError(t, err)
	assert.Nil(t, p, "no dimo_app means no profile")

	p, err = ReadProfile([]Service{
		svc("#dimo_redirect_2", "DimoRedirectUri", "http://localhost:8787/cb"),
		svc("#dimo_app", "DimoApp", "Fleet Example"),
		svc("#dimo_redirect_1", "DimoRedirectUri", "https://fleet.example/cb"),
	}, false)
	require.NoError(t, err)
	assert.Equal(t, &Profile{Name: "Fleet Example", RedirectURIs: []string{"https://fleet.example/cb", "http://localhost:8787/cb"}}, p, "redirects in id order")

	p, err = ReadProfile([]Service{svc("dimo_app", "DimoApp", "Solo")}, false)
	require.NoError(t, err)
	assert.Equal(t, &Profile{Name: "Solo", RedirectURIs: []string{}}, p)

	_, err = ReadProfile([]Service{svc("dimo_app", "DimoApp", " padded ")}, false)
	assert.Error(t, err, "a present profile that breaks the rules is an error, not nil")
	_, err = ReadProfile([]Service{svc("dimo_app", "DimoApp", "A"), svc("dimo_redirect_1", "DimoRedirectUri", "http://example.com")}, false)
	assert.Error(t, err)
}

// A document lists its services, so an id can appear twice, which an
// operation's map cannot hold; and a controlled DID's document (a car's) may
// carry no profile. Both are refused, as the SDK's appProfile refuses them.
func TestReadProfile_DuplicatesAndControlled(t *testing.T) {
	for label, services := range map[string][]Service{
		"dimo_app twice": {svc("#dimo_app", "DimoApp", "Fleet"), svc("#dimo_app", "DimoApp", "Other")},
		"a redirect twice, with and without #": {
			svc("#dimo_app", "DimoApp", "Fleet"),
			svc("#dimo_redirect_1", "DimoRedirectUri", "https://a.example/cb"),
			svc("dimo_redirect_1", "DimoRedirectUri", "https://b.example/cb"),
		},
		"another service twice": {
			svc("#dimo_app", "DimoApp", "Fleet"),
			svc("#storage", "DimoStorageNode", "https://a.example"), svc("#storage", "DimoStorageNode", "https://b.example"),
		},
	} {
		t.Run(label, func(t *testing.T) {
			_, err := ReadProfile(services, false)
			assert.Error(t, err)
		})
	}

	_, err := ReadProfile([]Service{svc("#dimo_app", "DimoApp", "Fleet")}, true)
	assert.Error(t, err, "a controlled DID carries no profile")
	p, err := ReadProfile([]Service{svc("#dimo_org_host", "DimoOrgHost", "https://h.example")}, true)
	require.NoError(t, err)
	assert.Nil(t, p, "no dimo_app is no profile, controlled or not")
}
