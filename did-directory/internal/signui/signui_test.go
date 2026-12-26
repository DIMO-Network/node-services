package signui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/signui/signuitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNothingRawIsShown(t *testing.T) {
	for in, quoted := range map[string]string{
		"":                   `""`,
		"two words":          `"two words"`,
		"a\nb\r\tc":          `"a\nb\r\tc"`,
		"\x1b[2J\x07\x00":    `"\x1b[2J\a\x00"`,
		"\u009b1m\x7f":       `"\u009b1m\x7f"`, // a control sequence without ESC, and DEL
		"\u202e\u2066":       `"\u202e\u2066"`, // which way the text runs
		"\u200b\u2060\ufeff": `"\u200b\u2060\ufeff"`,
		"\u2028\u00a0\u3164": `"\u2028\u00a0\u3164"`, // a line break, and two blanks that are no space
		"\u0430dmin":         `"\u0430dmin"`,         // a Cyrillic a
		"\xff\xc3":           `"\xff\xc3"`,           // no UTF-8
		`say "x" \n`:         `"say \"x\" \\n"`,
		" a  b   ":           `" a \x20b \x20\x20"`,
	} {
		assert.Equal(t, quoted, Quote(in))
		assert.Equal(t, quoted, Name(in))
	}
	for _, name := range []string{"did:dimo:lpjao45dwyfgdtucfimfuxc7", "sha256:ikBc1236XHgcEg5lNUPfYGgpmygL-Go10hv1-_JG67o", "2027-03-01T12:00:00+01:00",
		"arn:aws:kms:eu-central-1:111122223333:key/mrk-1", "/home/a.b/x~1/op.json", "https://h.example:8080"} {
		assert.Equal(t, name, Name(name))
		assert.Equal(t, `"`+name+`"`, Quote(name))
	}

	assert.Equal(t, `it says "no" \ to x\r\nFORGED \u202e\x1b[1A\xff, 1 of 2`, Line("it says \"no\" \\ to x\r\nFORGED \u202e\x1b[1A\xff, 1 of 2"))
	assert.Equal(t, `\x20a \x20b`, Line(" a  b"), "a space stands before it")
}

func TestALongTextIsCut(t *testing.T) {
	for text, n := range map[string]int{strings.Repeat("a", 301): 300, strings.Repeat("\u202e", 4000): 50} {
		shown := Quote(text)
		assert.True(t, Cut(text))
		assert.Equal(t, shown, Name(text))
		assert.LessOrEqual(t, len(shown), 360)
		assert.Contains(t, shown, fmt.Sprintf(`" (cut: the first %d of %d characters)`, n, len([]rune(text))))
	}
	assert.False(t, Cut(strings.Repeat("a", 300)))
	assert.Equal(t, strings.Repeat("a", 300), Name(strings.Repeat("a", 300)))
	assert.Equal(t, strings.Repeat("a", 600)+" (cut: the first 600 of 601 characters)", Line(strings.Repeat("a", 601)))
}

func TestWhole(t *testing.T) {
	long := strings.Repeat("a", 5000)
	assert.Equal(t, "  > "+long, Whole(long), "none of it is cut")
	assert.Equal(t, "  > one\n  > \n  > "+signuitest.Shown[:strings.Index(signuitest.Shown, `\n`)]+"\n  > "+signuitest.Shown[strings.Index(signuitest.Shown, `\n`)+2:],
		Whole("one\n\n"+signuitest.Hostile), "each line after a mark")
	assert.Equal(t, `  > \x20\x20a \x20{"b":"\u00e9"}`, Whole("  a  {\"b\":\"\u00e9\"}"))
	for _, text := range []string{signuitest.Hostile, signuitest.Flood, signuitest.Padded(80, 0, "x"), signuitest.Padded(100, 4, "x")} {
		signuitest.Check(t, Wrap(Whole(text+"\n"+text)))
	}
}

func TestWrap(t *testing.T) {
	own := strings.Repeat("a", 79) + "\n\n  two rows of its own\n"
	assert.Equal(t, own, Wrap(own))
	assert.Equal(t, strings.Repeat("a", 79)+"\n    | "+strings.Repeat("a", 73)+"\n    | aa", Wrap(strings.Repeat("a", 154)))
	assert.Equal(t, strings.Repeat("a", 60)+"\n    | "+strings.Repeat("b", 30)+" c\nd", Wrap(strings.Repeat("a", 60)+" "+strings.Repeat("b", 30)+" c\nd"))
	assert.Equal(t, strings.Repeat("a", 79)+"\n    | b", Wrap(strings.Repeat("a", 79)+" b"), "a space at the edge")
	assert.Equal(t, strings.Repeat("\u2014", 79)+"\n    | \u2014", Wrap(strings.Repeat("\u2014", 80)))
	for _, width := range []int{80, 100} {
		for before := range 100 {
			for _, text := range []string{signuitest.Padded(width, before, "The operation"), signuitest.Flood} {
				signuitest.Check(t, Wrap(strings.Repeat("x", before)+Quote(text)+", and so on"))
			}
		}
	}
}

func TestFill(t *testing.T) {
	text := Fill(strings.Repeat("words of its own ", 20) + "\n  - one\n\nlast")
	for _, row := range strings.Split(text, "\n") {
		assert.LessOrEqual(t, len(row), 79)
		assert.False(t, strings.HasPrefix(row, "    | "))
	}
	assert.Contains(t, text, "\n  - one\n\nlast")
	assert.Equal(t, strings.Repeat("a", 79)+"\nb", Fill(strings.Repeat("a", 79)+" b"))
	assert.Equal(t, strings.Repeat("a", 77)+" b", Fill(strings.Repeat("a", 77)+" b"))
}

func TestPlain(t *testing.T) {
	const hostile = `a\u001b[2J\u001b[H\u000d\u000aFORGED \u202e\u200b\u2028\u009b1m\u007f`
	assert.Equal(t, hostile, Plain(signuitest.Hostile))
	assert.Equal(t, `a  "b" \ \n \u0009`+"\u0160koda \U0001f697 \ufffd"+` \udb40\udc41`,
		Plain("a  \"b\" \\ \\n \t\u0160koda \U0001f697 \xff \U000e0041"), "what can be read stays")
	assert.Equal(t, signuitest.Flood, Plain(signuitest.Flood), "all of it")
	assert.Equal(t, "{\n  \\u001b\n}", PlainLines("{\n  \x1b\n}"))
	assert.Equal(t, hostile+", "+hostile+" and 3\n", Plainf("%s, %v and %d\n", signuitest.Hostile, errors.New(signuitest.Hostile), 3))
	assert.Equal(t, "nothing: %s <nil>", Plainf("nothing: %%s %v", nil))
}

func TestJSON(t *testing.T) {
	in := []string{signuitest.Hostile, "\u0430\U0001f697", "  "}
	raw, err := json.Marshal(in)
	require.NoError(t, err)
	text := JSON(raw)
	signuitest.Check(t, string(text))
	var out []string
	require.NoError(t, json.Unmarshal(text, &out))
	assert.Equal(t, in, out)
}

func TestOutside(t *testing.T) {
	assert.NoError(t, Outside(nil))
	err := Outside(&os.PathError{Op: "open", Path: "a\nFORGED", Err: os.ErrNotExist})
	assert.Equal(t, `open a\nFORGED: file does not exist`, err.Error())
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestDescribeKeyOfNoKey(t *testing.T) {
	assert.Contains(t, DescribeKey("\x1b[2J"), `(no valid key, "\x1b[2J")`)
	assert.Contains(t, DescribeKey("\x1b[2J\nFORGED--------------------------------------\u202e"), `(no valid key, "\x1b[2J\nFORGED-----...-----\u202e")`)
}
