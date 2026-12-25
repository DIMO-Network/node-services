package signui

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Whoever signs goes by what the terminal shows them. A text that comes from a file, from
// a registry or from KMS can hold more than text: it can move the cursor and write over a
// line, begin a line of its own, turn the direction of what follows, or hold characters
// that nobody sees. So everything that the program did not make itself is shown by one of
// the functions here. What is signed is the text as it was.

// Quote shows a text in quote marks, as a Go string of printable ASCII. Any other
// character is an escape, so that a look-alike letter shows too.
func Quote(s string) string { return strconv.QuoteToASCII(s) }

// Name shows what should be one word: a DID, a CID, an id, a time, the name of a file. It
// stands as it is if it is one, and like Quote otherwise.
func Name(s string) string {
	odd := func(c rune) bool {
		return (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && !strings.ContainsRune("-._~:/+=@#%", c)
	}
	if s == "" || strings.ContainsFunc(s, odd) {
		return Quote(s)
	}
	return s
}

// Line shows a sentence that somebody else wrote, such as the text of an error, as a part
// of one line: it is as Quote shows it, less the quote marks around it and the escapes of
// those inside.
func Line(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		c, size := utf8.DecodeRuneInString(s)
		if c >= ' ' && c <= '~' {
			b.WriteRune(c)
		} else {
			quoted := Quote(s[:size])
			b.WriteString(quoted[1 : len(quoted)-1])
		}
		s = s[size:]
	}
	return b.String()
}

// Outside returns err as an error whose text is a Line. It is for one that has words of a
// file, a registry or KMS in it.
func Outside(err error) error {
	if err == nil {
		return nil
	}
	return outside{err}
}

type outside struct{ error }

func (o outside) Error() string { return Line(o.error.Error()) }
func (o outside) Unwrap() error { return o.error }
