package did

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// plainOpLine and plainEntryLine are canonical lines as text. What they say is
// not checked when they are decoded.
const (
	plainOpLine = `{"seq":7,"did":"did:dimo:a","cid":"Qm","operation":{"type":"plc_tombstone","rotationKeys":null,` +
		`"verificationMethods":{},"alsoKnownAs":[],"services":{"dimo_delete":{"type":"DimoDeleteMode","endpoint":"soft"}},` +
		`"prev":"QmPrev","alg":"ES256","sig":"AA"},"createdAt":"2026-12-24T12:00:00.000001Z","pqSunset":null,"receipt":"AAEC"}`
	plainEntryLine = `{"seq":1,"entry":{"n":1,"network":"prod","prev":"","kind":"receiptKey","value":null,` +
		`"key":"did:key:zK","lastSeq":null},"sigs":[{"root":"did:key:zR","sig":"AA"}],` +
		`"createdAt":"2026-12-24T12:00:00.000001Z","receipt":"AAEC"}`
)

func TestDecodeLine(t *testing.T) {
	l, err := DecodeLine([]byte(plainOpLine))
	require.NoError(t, err)
	assert.Nil(t, l.Entry)
	assert.Equal(t, int64(7), l.Seq())
	assert.Equal(t, &OpLine{Seq: 7, DID: "did:dimo:a", CID: "Qm", Operation: Operation{Type: OpTypeTombstone,
		VerificationMethods: map[string]string{}, AlsoKnownAs: []string{},
		Services: map[string]Service{"dimo_delete": {Type: "DimoDeleteMode", Endpoint: "soft"}},
		Prev:     ptr("QmPrev"), Alg: "ES256", Sig: "AA"},
		CreatedAt: "2026-12-24T12:00:00.000001Z", Receipt: "AAEC"}, l.Op)

	l, err = DecodeLine([]byte(plainEntryLine))
	require.NoError(t, err)
	assert.Nil(t, l.Op)
	assert.Equal(t, int64(1), l.Seq())
	assert.Equal(t, &EntryLine{Seq: 1, Entry: RegistryEntry{N: 1, Network: "prod", Kind: KindReceiptKey, Key: ptr("did:key:zK")},
		Sigs: []RootSig{{Root: "did:key:zR", Sig: "AA"}}, CreatedAt: "2026-12-24T12:00:00.000001Z", Receipt: "AAEC"}, l.Entry)
}

// A receipt covers the marshalled entry line, and a mirror serves what it
// marshals, so what the registry writes must come back as the same bytes,
// whatever a client put into an operation.
func TestLineRoundTrip(t *testing.T) {
	log := startedLog(t)
	submitted := func(text string) Operation {
		op, err := DecodeOperation([]byte(text))
		require.NoError(t, err)
		return *op
	}
	op := func(o Operation) Line {
		return Line{Op: &OpLine{Seq: 9, DID: "did:dimo:a", CID: "Qm", Operation: o, CreatedAt: "2026-12-24T12:00:00.000001Z",
			PQSunset: ptr("2030-01-01T00:00:00Z"), Receipt: "AAEC"}}
	}
	_, update := uncontrolled(t)
	entry := log.step(log.add(KindRootKey, rootSigner(t, 3)), 0, log.k1)
	for name, l := range map[string]Line{
		"every field":  op(*everyField()),
		"no field":     op(Operation{}),
		"an update":    op(*update),
		"no sunset":    {Op: opLine(t, 3, nil, log.k1)},
		"an entry":     {Entry: entry.line},
		"empty lists":  op(submitted(`{"type":"t","pqCommits":[],"network":"","controlCommitment":"","rotationKeys":[],"services":{}}`)),
		"escapes":      op(submitted(`{"alsoKnownAs":["<&>\u2028\u0007\ud800\"\\\/\u00e9é","\b\f\n\r\t"]}`)),
		"unsorted map": op(submitted(`{"verificationMethods":{"b":"1","a":"2","B":"3"}}`)),
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(l)
			require.NoError(t, err)
			back, err := DecodeLine(raw)
			require.NoError(t, err)
			assert.Equal(t, l.Seq(), back.Seq())
			again, err := json.Marshal(back)
			require.NoError(t, err)
			assert.Equal(t, string(raw), string(again))

			// White space between values is no second spelling: a list of lines
			// may come indented.
			var loose bytes.Buffer
			require.NoError(t, json.Indent(&loose, raw, "", "  "))
			back, err = DecodeLine(loose.Bytes())
			require.NoError(t, err)
			again, err = json.Marshal(back)
			require.NoError(t, err)
			assert.Equal(t, string(raw), string(again))
		})
	}

	// The line that comes back is the one the receipt covers.
	raw, err := json.Marshal(Line{Entry: entry.line})
	require.NoError(t, err)
	back, err := DecodeLine(raw)
	require.NoError(t, err)
	assert.Equal(t, entry.line, back.Entry)
}

func TestDecodeLineRefusesUnknownWrongCaseAndDuplicateKeys(t *testing.T) {
	for name, c := range map[string][3]string{
		"unknown":                           {plainOpLine, `"seq":7`, `"seq":7,"n":1`},
		"wrong case":                        {plainOpLine, `"pqSunset"`, `"pqsunset"`},
		"duplicate":                         {plainOpLine, `"seq":7`, `"seq":6,"seq":7`},
		"unknown in the operation":          {plainOpLine, `"type":"plc_tombstone"`, `"type":"plc_tombstone","pqcommitments":[]`},
		"wrong case in the operation":       {plainOpLine, `"rotationKeys"`, `"RotationKeys"`},
		"duplicate in the operation":        {plainOpLine, `"alg":"ES256"`, `"alg":"ES256K","alg":"ES256"`},
		"wrong case in a service":           {plainOpLine, `"endpoint"`, `"Endpoint"`},
		"duplicate service":                 {plainOpLine, `"services":{`, `"services":{"dimo_delete":{"type":"DimoDeleteMode","endpoint":"hard"},`},
		"an operation line with an entry":   {plainOpLine, `"operation"`, `"entry":null,"operation"`},
		"an operation line with sigs":       {plainOpLine, `"operation"`, `"sigs":[],"operation"`},
		"an operation in another case":      {plainOpLine, `"operation"`, `"Operation"`},
		"entry line, unknown":               {plainEntryLine, `"seq":1`, `"seq":1,"pqSunset":null`},
		"entry line, wrong case":            {plainEntryLine, `"sigs"`, `"Sigs"`},
		"entry line, duplicate":             {plainEntryLine, `"seq":1`, `"seq":1,"seq":1`},
		"entry line, two entries":           {plainEntryLine, `"sigs"`, `"entry":{"n":1},"sigs"`},
		"entry line, unknown in the entry":  {plainEntryLine, `"n":1`, `"n":1,"note":""`},
		"entry line, case in the entry":     {plainEntryLine, `"lastSeq"`, `"lastseq"`},
		"entry line, duplicate in it":       {plainEntryLine, `"value":null`, `"value":null,"value":null`},
		"entry line, unknown in a sig":      {plainEntryLine, `"root"`, `"alg":"","root"`},
		"entry line, duplicate in a sig":    {plainEntryLine, `"root"`, `"root":"x","root"`},
		"entry line with an operation":      {plainEntryLine, `"entry"`, `"operation":null,"entry"`},
		"an entry line in another case":     {plainEntryLine, `"entry"`, `"Entry"`},
		"neither an operation nor an entry": {plainEntryLine, `"entry"`, `"checkpoint"`},
	} {
		t.Run(name, func(t *testing.T) {
			text := strings.Replace(c[0], c[1], c[2], 1)
			require.NotEqual(t, c[0], text)
			l, err := DecodeLine([]byte(text))
			assert.ErrorIs(t, err, ErrUnknownField)
			assert.Zero(t, l)
		})
	}
}

func TestDecodeLineRefusesWhatIsNoLine(t *testing.T) {
	edit := func(line, old, new string) string {
		text := strings.Replace(line, old, new, 1)
		require.NotEqual(t, line, text)
		return text
	}
	start := strings.Index(plainOpLine, `{"type"`)
	end := strings.Index(plainOpLine, `,"createdAt"`)
	operation := plainOpLine[start:end]
	for name, text := range map[string]string{
		"nothing":                 "",
		"null":                    "null",
		"a list":                  "[" + plainOpLine + "]",
		"an empty object":         "{}",
		"a text":                  `"entry"`,
		"cut short":               plainOpLine[:len(plainOpLine)-1],
		"two lines":               plainOpLine + "\n" + plainOpLine,
		"no operation":            edit(plainOpLine, `"operation":`+operation+`,`, ``),
		"a null operation":        edit(plainOpLine, operation, `null`),
		"an operation as a text":  edit(plainOpLine, operation, `"{}"`),
		"an operation in a list":  edit(plainOpLine, operation, `[`+operation+`]`),
		"a seq as a text":         edit(plainOpLine, `"seq":7`, `"seq":"7"`),
		"a seq with a fraction":   edit(plainOpLine, `"seq":7`, `"seq":7.0`),
		"a seq with an exponent":  edit(plainOpLine, `"seq":7`, `"seq":7e0`),
		"a seq beyond 64 bits":    edit(plainOpLine, `"seq":7`, `"seq":9223372036854775808`),
		"an n with a fraction":    edit(plainEntryLine, `"n":1`, `"n":1.0`),
		"an entry that is a list": edit(plainEntryLine, `"entry":{`, `"entry":[{`),
	} {
		l, err := DecodeLine([]byte(text))
		assert.Error(t, err, name)
		assert.Zero(t, l, name)
	}
}

// Text that decodes to a line but is not how the registry writes that line. A
// verifier that hashes the bytes it was sent would disagree with one that
// marshals them again.
func TestDecodeLineRefusesASecondSpelling(t *testing.T) {
	for name, c := range map[string][3]string{
		"a field left out":               {plainOpLine, `"pqSunset":null,`, ``},
		"fields in another order":        {plainOpLine, `"seq":7,"did":"did:dimo:a"`, `"did":"did:dimo:a","seq":7`},
		"null for a seq":                 {plainOpLine, `"seq":7`, `"seq":null`},
		"null for a cid":                 {plainOpLine, `"cid":"Qm"`, `"cid":null`},
		"an escape":                      {plainOpLine, `"cid":"Qm"`, `"cid":"\u0051m"`},
		"a field that is left out empty": {plainOpLine, `"prev"`, `"pqCommits":[],"prev"`},
		"operation fields out of order":  {plainOpLine, `"alg":"ES256","sig":"AA"`, `"sig":"AA","alg":"ES256"`},
		"entry line, a null left out":    {plainEntryLine, `"value":null,`, ``},
		"entry line, no sigs":            {plainEntryLine, `"sigs":[{"root":"did:key:zR","sig":"AA"}],`, ``},
		"entry line, null for the entry": {plainEntryLine, `"entry":{"n":1,"network":"prod","prev":"","kind":"receiptKey","value":null,"key":"did:key:zK","lastSeq":null}`, `"entry":null`},
		"entry line, null for n":         {plainEntryLine, `"n":1`, `"n":null`},
		"entry line, entry out of order": {plainEntryLine, `"value":null,"key":"did:key:zK"`, `"key":"did:key:zK","value":null`},
		"entry line, minus zero":         {plainEntryLine, `"n":1`, `"n":-0`},
		"entry line, an empty receipt":   {plainEntryLine, `"receipt":"AAEC"`, `"receipt":""`},
	} {
		t.Run(name, func(t *testing.T) {
			text := strings.Replace(c[0], c[1], c[2], 1)
			require.NotEqual(t, c[0], text)
			l, err := DecodeLine([]byte(text))
			assert.ErrorIs(t, err, ErrNonCanonical)
			assert.Zero(t, l)
		})
	}
}

// A line without a receipt decodes, so that what refuses it is the check of the
// receipt, with the reason ErrReceipt.
func TestLineWithoutReceiptIsErrReceipt(t *testing.T) {
	log := startedLog(t)
	raw, err := json.Marshal(opLine(t, 5, nil, log.k1))
	require.NoError(t, err)
	at := bytes.Index(raw, []byte(`,"receipt":`))
	for name, text := range map[string]string{
		"left out": string(raw[:at]) + `}`,
		"empty":    string(raw[:at]) + `,"receipt":""}`,
	} {
		l, err := DecodeLine([]byte(text))
		require.NoError(t, err, name)
		_, err = log.state.VerifyOperationReceipt(l.Op)
		assert.ErrorIs(t, err, ErrReceipt, name)
	}

	// The rest of such a line has its one form all the same.
	for name, text := range map[string]string{
		"null":          string(raw[:at]) + `,"receipt":null}`,
		"another order": `{"did":"d","seq":5` + string(raw[strings.Index(string(raw), `,"cid"`):at]) + `}`,
	} {
		_, err = DecodeLine([]byte(text))
		assert.ErrorIs(t, err, ErrNonCanonical, name)
	}

	s := log.step(log.sunset("2030-01-01T00:00:00Z"), 0, log.k1)
	s.line.Receipt = ""
	raw, err = json.Marshal(s.line)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "receipt")
	l, err := DecodeLine(raw)
	require.NoError(t, err)
	s.line = l.Entry
	_, err = s.verify()
	assert.ErrorIs(t, err, ErrReceipt)
}

func TestDecodeLineLists(t *testing.T) {
	ops, err := DecodeOpLines([]byte("[" + plainOpLine + ",\n " + plainOpLine + "]\n"))
	require.NoError(t, err)
	require.Len(t, ops, 2)
	one, err := DecodeLine([]byte(plainOpLine))
	require.NoError(t, err)
	assert.Equal(t, *one.Op, ops[1])
	raw, err := json.Marshal(ops)
	require.NoError(t, err)
	assert.Equal(t, "["+plainOpLine+","+plainOpLine+"]", string(raw))

	entries, err := DecodeEntryLines([]byte("[" + plainEntryLine + "]"))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	one, err = DecodeLine([]byte(plainEntryLine))
	require.NoError(t, err)
	assert.Equal(t, *one.Entry, entries[0])

	ops, err = DecodeOpLines([]byte("[]"))
	assert.NoError(t, err)
	assert.Empty(t, ops)
	entries, err = DecodeEntryLines([]byte("[]"))
	assert.NoError(t, err)
	assert.Empty(t, entries)

	bad := strings.Replace(plainOpLine, `"alg"`, `"Alg"`, 1)
	for name, c := range map[string]struct {
		text string
		want error
	}{
		"nothing":                    {"", nil},
		"null":                       {"null", nil},
		"a line, no list":            {plainOpLine, nil},
		"a null line":                {"[null]", nil},
		"trailing data":              {"[" + plainOpLine + "] []", nil},
		"cut short":                  {"[" + plainOpLine, nil},
		"an entry among operations":  {"[" + plainOpLine + "," + plainEntryLine + "]", ErrUnknownField},
		"a bad operation, the last":  {"[" + plainOpLine + "," + bad + "]", ErrUnknownField},
		"a second spelling":          {"[" + strings.Replace(plainOpLine, `"pqSunset":null,`, ``, 1) + "]", ErrNonCanonical},
		"JSON Lines, as /export has": {plainOpLine + "\n" + plainOpLine, nil},
	} {
		lines, err := DecodeOpLines([]byte(c.text))
		require.Error(t, err, name)
		assert.Nil(t, lines, name)
		if c.want != nil {
			assert.ErrorIs(t, err, c.want, name)
		}
	}
	for name, text := range map[string]string{
		"nothing": "", "null": "null", "a line, no list": plainEntryLine, "a null line": "[null]",
		"an operation among entries": "[" + plainEntryLine + "," + plainOpLine + "]",
		"a field in another case":    "[" + strings.Replace(plainEntryLine, `"kind"`, `"Kind"`, 1) + "]",
	} {
		lines, err := DecodeEntryLines([]byte(text))
		assert.Error(t, err, name)
		assert.Nil(t, lines, name)
	}
}

func TestLineIsOneOfTheTwo(t *testing.T) {
	op, entry := &OpLine{Seq: 3}, &EntryLine{Seq: 4}
	assert.Equal(t, int64(3), Line{Op: op}.Seq())
	assert.Equal(t, int64(4), Line{Entry: entry}.Seq())
	assert.Zero(t, Line{}.Seq())
	for _, l := range []Line{{}, {Op: op, Entry: entry}} {
		_, err := json.Marshal(l)
		assert.Error(t, err)
	}
	want, err := json.Marshal(op)
	require.NoError(t, err)
	got, err := json.Marshal(Line{Op: op})
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got))
}
