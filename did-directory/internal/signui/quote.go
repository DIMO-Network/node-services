package signui

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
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
// which escape and cut it, or by Whole, which only escapes it, and goes out through Wrap,
// which breaks the rows. What is signed is the text as it was.

const (
	// columns is the most that a row takes. Some terminals of 80 go to the next row once
	// the last column is full.
	columns = 79
	// goesOn begins every row that is not the start of a line. No line of a program
	// begins with it.
	goesOn = "    | "

	// ofTheirs begins every line of Whole.
	ofTheirs = "  > "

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

// Whole shows all of a text that somebody else wrote, however long it is, to a person who
// has to agree to every word of it. Each of its lines stands after a mark, so that none can
// pass for one of the program's own. Otherwise it is as Line shows it.
func Whole(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		shown, _ := show(l, math.MaxInt, false)
		lines[i] = ofTheirs + shown
	}
	return strings.Join(lines, "\n")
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

// Plain shows a text as it is, but for what is not printable: that stands there as JSON
// writes it, \u001b for an escape. It is for the output of a command that asks for nothing
// and signs nothing. Scripts read that, so the text stays whole and on its line, and one
// in JSON still says the same. Before a signature a text is shown by Quote, Name or Line.
func Plain(text string) string {
	var b strings.Builder
	for _, c := range text {
		if unicode.IsPrint(c) {
			b.WriteRune(c)
		} else {
			writeUnits(&b, c)
		}
	}
	return b.String()
}

// PlainLines is Plain for a text that the program itself has laid out in lines, as
// json.Indent does.
func PlainLines(text string) string {
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = Plain(lines[i])
	}
	return strings.Join(lines, "\n")
}

// Plainf is fmt.Sprintf that shows every text and error among args as Plain does.
func Plainf(format string, args ...any) string {
	if false {
		_ = fmt.Sprintf(format, args...) // go vet checks the calls of this as those of Sprintf.
	}
	plain := make([]any, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case error:
			plain[i] = Plain(v.Error())
		case string:
			plain[i] = Plain(v)
		default:
			plain[i] = a
		}
	}
	return fmt.Sprintf(format, plain...)
}

// writeUnits writes c as an escape in a JSON string.
func writeUnits(b *strings.Builder, c rune) {
	for _, unit := range utf16.AppendRune(nil, c) {
		fmt.Fprintf(b, `\u%04x`, unit)
	}
}

// JSON escapes what is not printable ASCII in a JSON text, which then stands for the same
// value. It is for a text that another program reads, and that a terminal may get.
func JSON(text []byte) []byte {
	var b strings.Builder
	for _, c := range string(text) {
		if c <= '~' {
			b.WriteRune(c)
		} else {
			writeUnits(&b, c)
		}
	}
	return []byte(b.String())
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
