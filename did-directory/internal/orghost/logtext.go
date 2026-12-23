package orghost

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// What a customer node sends, or its dauth answers, ends up in this host's log:
// the names in a request, the reason a fetch failed. These bound how much of it
// one line holds and keep it plain ASCII, so a node can neither flood the log
// nor write something that reads as anything else. How many lines it causes is
// bounded by its rate on /authorize, and by the one fetch of its keys a minute.
const (
	maxLogText = 512
	// maxLogName is well over any DID but a post-quantum did:key.
	maxLogName = 256
	// maxLogAbilities is over a line with every ability there is.
	maxLogAbilities = 1024
)

// logText is s for a log line: anything but printable ASCII escaped as Go
// writes it, and cut at maxLogText.
func logText(s string) string { return escapeTo(s, maxLogText) }

// logErr is err's text for a log line.
func logErr(err error) string {
	if err == nil {
		return ""
	}
	return logText(err.Error())
}

func escapeTo(s string, limit int) string {
	var b strings.Builder
	for i, r := range s {
		out := string(r)
		if r < ' ' || r > '~' {
			out = strings.Trim(strconv.QuoteRuneToASCII(r), "'")
		}
		if b.Len()+len(out) > limit {
			return fmt.Sprintf("%s... (%d bytes more)", b.String(), len(s)-i)
		}
		b.WriteString(out)
	}
	return b.String()
}

// logName is a DID or a URI for a log line. One longer than maxLogName is cut
// and gets the SHA-256 of the whole, so two that differ still read differently
// and one can be looked for.
func logName(s string) string {
	if len(s) > maxLogName {
		sum := sha256.Sum256([]byte(s))
		return escapeTo(s[:maxLogName/2], maxLogName) + "...sha256:" + hex.EncodeToString(sum[:])
	}
	return escapeTo(s, maxLogName)
}

func logNames(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = logName(n)
	}
	return out
}

// logAbilities is the abilities a request names, as many as fit.
func logAbilities(abilities []string) []string {
	var out []string
	size := 0
	for i, a := range abilities {
		a = escapeTo(a, maxAbilityLength)
		if size += len(a); size > maxLogAbilities {
			return append(out, fmt.Sprintf("... (%d more)", len(abilities)-i))
		}
		out = append(out, a)
	}
	return out
}
