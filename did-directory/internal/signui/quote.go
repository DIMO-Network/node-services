package signui

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Whoever signs goes by what the terminal shows them. A text that comes from a file, from
// a registry or from KMS can hold more than text: it can move the cursor and write over a
// line, begin a line of its own, turn the direction of what follows, or hold characters
// that nobody sees. And with nothing but letters and spaces it can be so long that the
// terminal breaks it into rows, which its writer has made to look like the program's own.
//
// So everything that the program did not make itself is shown by Quote, Name or Line,
// which escape and cut it, and goes out through Wrap, which breaks the rows. What is
// signed is the text as it was.

const (
	// columns is the most that a row takes. Some terminals of 80 go to the next row once
	// the last column is full.
	columns = 79
	// goesOn begins every row that is not the start of a line. No line of a program
	// begins with it.
	goesOn = "    | "

	// longestQuote and longestLine are how much is shown of one text.
	longestQuote = 300
	longestLine  = 600
)

// Quote shows a text in quote marks, as a Go string of printable ASCII. Any other
// character is an escape, so that a look-alike letter shows too, and so is a space that
// follows a space. If the text is long, only its beginning is there, and after it how
// long it is.
func Quote(s string) string {
	shown, cut := show(s, longestQuote, true)
	return `"` + shown + `"` + cut
}

// Cut reports whether Quote, and Name, show less than all of s.
func Cut(s string) bool {
	_, cut := show(s, longestQuote, true)
	return cut != ""
}

// Name shows what should be one word: a DID, a CID, an id, a time, the name of a file. It
// stands as it is if it is one, and like Quote otherwise.
func Name(s string) string {
	odd := func(c rune) bool {
		return (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && !strings.ContainsRune("-._~:/+=@#%", c)
	}
	if s == "" || len(s) > longestQuote || strings.ContainsFunc(s, odd) {
		return Quote(s)
	}
	return s
}

// Line shows a sentence that somebody else wrote, such as the text of an error, as a part
// of a line: it is as Quote shows it, less the quote marks around it and the escapes of
// those inside.
func Line(s string) string {
	shown, cut := show(s, longestLine, false)
	return shown + cut
}

// show escapes s and stops before most characters are full. cut then says so.
func show(s string, most int, quoted bool) (shown, cut string) {
	var b strings.Builder
	n, space := 0, !quoted // What stands before a Line is a space already.
	for rest := s; rest != ""; n++ {
		c, size := utf8.DecodeRuneInString(rest)
		piece := rest[:size]
		switch {
		case c == ' ' && space:
			piece = `\x20`
		case quoted && (c == '"' || c == '\\'):
			piece = `\` + piece
		case c < ' ' || c > '~':
			q := strconv.QuoteToASCII(piece)
			piece = q[1 : len(q)-1]
		}
		if b.Len()+len(piece) > most {
			return b.String(), fmt.Sprintf(" (cut: the first %d of %d characters)", n, utf8.RuneCountInString(s))
		}
		b.WriteString(piece)
		space, rest = c == ' ', rest[size:]
	}
	return b.String(), ""
}

// Wrap breaks each line of text that is wider than a terminal of 80 columns. A row that
// goes on with a line begins with a mark, so that a text from outside never begins one,
// however long it is.
func Wrap(text string) string {
	var b strings.Builder
	for i, line := range strings.Split(text, "\n") {
		if i > 0 {
			b.WriteByte('\n')
		}
		rest, room := []rune(line), columns
		for len(rest) > room {
			at := room // in the middle of a word that is too long for a row
			for j := room; j > room/2; j-- {
				if rest[j] == ' ' {
					at = j + 1
					break
				}
			}
			b.WriteString(strings.TrimRight(string(rest[:at]), " "))
			b.WriteString("\n" + goesOn)
			rest, room = rest[at:], columns-len(goesOn)
		}
		b.WriteString(string(rest))
	}
	return b.String()
}

// Fill breaks a program's own words into rows between words, without the mark of Wrap.
// Nothing from outside may be in them: that goes on a line below. A line break in own
// stays.
func Fill(own string) string {
	var b strings.Builder
	for i, line := range strings.Split(own, "\n") {
		if i > 0 {
			b.WriteByte('\n')
		}
		at := 0
		for j, word := range strings.Split(line, " ") {
			switch {
			case j == 0:
			case at+1+len(word) > columns:
				b.WriteByte('\n')
				at = 0
			default:
				b.WriteByte(' ')
				at++
			}
			b.WriteString(word)
			at += len(word)
		}
	}
	return b.String()
}

// Fprintf is fmt.Fprintf for a message to a person: every text and error among args is
// shown as a Line, and the whole goes through Wrap.
func Fprintf(w io.Writer, format string, args ...any) error {
	safe := make([]any, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case error:
			safe[i] = Line(v.Error())
		case string:
			safe[i] = Line(v)
		case fmt.Stringer:
			safe[i] = Line(v.String())
		default:
			safe[i] = a
		}
	}
	_, err := io.WriteString(w, Wrap(fmt.Sprintf(format, safe...)))
	return err
}

// JSON escapes what is not printable ASCII in a JSON text, which then stands for the same
// value. It is for a text that another program reads, and that a terminal may get.
func JSON(text []byte) []byte {
	out := make([]byte, 0, len(text))
	for _, c := range string(text) {
		if c <= '~' {
			out = append(out, byte(c))
			continue
		}
		for _, unit := range utf16.AppendRune(nil, c) {
			out = fmt.Appendf(out, `\u%04x`, unit)
		}
	}
	return out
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
