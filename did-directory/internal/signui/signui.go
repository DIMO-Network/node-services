// Package signui is what the commands that sign for a person have in common: how they
// name a key to them, and how they ask before they sign.
package signui

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// Prompt is where a command asks a person, and where they answer.
type Prompt struct {
	In       io.Reader
	Terminal bool // whether a person types on In
	Out      io.Writer
}

// Stdin returns the Prompt of this process, which asks on out.
func Stdin(out io.Writer) Prompt {
	// Not a pipe and not a file. /dev/null passes for a terminal and then gives no
	// answer, which is a no.
	info, err := os.Stdin.Stat()
	return Prompt{In: os.Stdin, Terminal: err == nil && info.Mode()&os.ModeCharDevice != 0, Out: out}
}

// Confirm has a person agree to what the command has shown them. yes is the --yes
// flag, which stands for the answer where there is no terminal. A pipe does not: what
// it sends may have been meant for something else.
func (p Prompt) Confirm(yes bool, question string) error {
	if yes {
		return nil
	}
	if !p.Terminal {
		return errors.New("not confirmed, and nothing was done: run it on a terminal, or read the above and add --yes")
	}
	// If Out is gone nobody sees the question, and nobody answers it.
	const answer = "Type yes to go on: "
	sep := " "
	if last := question[strings.LastIndexByte(question, '\n')+1:]; len(last)+len(sep+answer) > columns {
		sep = "\n"
	}
	_, _ = fmt.Fprint(p.Out, question+sep+answer)
	typed, err := bufio.NewReader(p.In).ReadString('\n')
	if err != nil {
		_, _ = fmt.Fprintln(p.Out) // Nobody pressed return.
	}
	switch strings.TrimSpace(typed) {
	case "yes":
		return nil
	case "":
		return errors.New("not confirmed, and nothing was done: where nobody can answer, read the above and add --yes")
	default:
		return errors.New("not confirmed, and nothing was done")
	}
}

// Fingerprint names a key in what a person reads and compares: the first 80 bits
// of the SHA-256 of its did:key, which is thousands of characters long.
func Fingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	h := hex.EncodeToString(sum[:10])
	return strings.Join([]string{h[:4], h[4:8], h[8:12], h[12:16], h[16:]}, "-")
}

// DescribeKey is a key's fingerprint, its algorithm, and enough of the did:key to
// find it in a file.
func DescribeKey(key string) string {
	short := key
	if len(key) > 32 {
		short = key[:16] + "..." + key[len(key)-8:]
	}
	alg := "no valid key"
	if pub, err := didkey.Decode(key); err == nil {
		alg = pub.Algorithm()
	} else {
		short = Quote(short)
	}
	return fmt.Sprintf("%s  (%s, %s)", Fingerprint(key), alg, short)
}
