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
)

// Check fails if text, the output of a command, can do more to a terminal than fill it
// with the command's own lines, or if Hostile has added one to them.
func Check(t testing.TB, text string) {
	t.Helper()
	if strings.Contains(text, "\n"+forged) {
		t.Errorf("a text from outside has broken out of its line: %q", text)
	}
	for _, c := range text {
		if (c < ' ' || c > '~') && c != '\n' && c != '\t' {
			t.Errorf("%U is shown as it is: %q", c, text)
			return
		}
	}
}
