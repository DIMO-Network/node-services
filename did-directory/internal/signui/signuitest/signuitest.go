// Package signuitest checks what the commands that sign for a person show them.
package signuitest

import (
	"strings"
	"testing"
)

const (
	// Hostile is a text that would rewrite a terminal, turn the direction of what
	// follows, hide in it, and add a line of its own.
	Hostile = "a\x1b[2J\x1b[H\r\n" + forged + " \u202e\u200b\u2028\u009b1m\x7f"
	// Shown is how all of it looks where it is shown.
	Shown = `a\x1b[2J\x1b[H\r\n` + forged + ` \u202e\u200b\u2028\u009b1m\x7f`

	forged = "FORGED"
	// mark is in Flood alone.
	mark = "@"
)

// Flood is a text without a space that is longer than any row.
var Flood = strings.Repeat(mark, 700)

// Padded draws lines of its own on a terminal of a width, by filling each up with
// spaces to its end. before is how many columns are taken when it starts.
func Padded(width, before int, lines ...string) string {
	b := strings.Builder{}
	b.WriteString(strings.Repeat(" ", max(0, width-before%width)))
	for _, l := range lines {
		row := forged + " " + l + strings.Repeat(" ", width)
		b.WriteString(row[:width])
	}
	return b.String()
}

// Rows are the rows that a terminal of a width makes of text.
func Rows(text string, width int) []string {
	var rows []string
	for _, line := range strings.Split(text, "\n") {
		for len(line) > width {
			rows, line = append(rows, line[:width]), line[width:]
		}
		rows = append(rows, line)
	}
	return rows
}

// Squeeze is text without its layout: the breaks, the marks of signui.Wrap and the spaces.
// Two texts that are the same but for their rows are equal then.
func Squeeze(text string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(text, "\n    | ", "")), "")
}

// Check fails if text, the output of a command, can do more to a terminal than fill it
// with the command's own rows: if it is not Printable, or if a row begins with Hostile,
// Flood or Padded on a terminal of 80 or of 100 columns, where a line that is too long
// goes on in the next row.
func Check(t testing.TB, text string) {
	t.Helper()
	Printable(t, text)
	for _, width := range []int{80, 100} {
		for _, row := range Rows(text, width) {
			row = strings.TrimLeft(row, " ")
			if strings.HasPrefix(row, forged) || strings.HasPrefix(row, mark) {
				t.Errorf("a text from outside begins a row of %d columns: %q in %q", width, row, text)
				return
			}
		}
	}
}

// Narrow fails if a line of text is wider than a terminal of 80 columns, so that the
// terminal would break it and not the command.
func Narrow(t testing.TB, text string) {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if len(line) > 80 {
			t.Errorf("a line of %d columns: %q", len(line), line)
		}
	}
}

// Printable fails if text has a character that is more than text to a terminal.
func Printable(t testing.TB, text string) {
	t.Helper()
	for _, c := range text {
		if (c < ' ' || c > '~') && c != '\n' && c != '\t' {
			t.Errorf("%U is shown as it is: %q", c, text)
			return
		}
	}
}
