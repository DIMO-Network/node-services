// Command didvectors writes the golden DID operation vectors as JSON.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"

	"github.com/DIMO-Network/did-directory/internal/did"
	"github.com/DIMO-Network/did-directory/pkg/control"
	"github.com/DIMO-Network/did-directory/pkg/odrl"
)

func main() {
	out := flag.String("out", "testdata/vectors/did-ops.json", "DID operation vectors output file")
	controlOut := flag.String("control-out", "testdata/vectors/control.json", "control commitment vectors output file")
	odrlOut := flag.String("odrl-out", "testdata/vectors/odrl.json", "ODRL grant vectors output file")
	flag.Parse()

	ops, err := did.GenerateVectors()
	if err != nil {
		log.Fatal(err)
	}
	ctl, err := control.GenerateVectors()
	if err != nil {
		log.Fatal(err)
	}
	grants, err := odrl.GenerateVectors()
	if err != nil {
		log.Fatal(err)
	}
	write(*out, ops)
	write(*controlOut, ctl)
	write(*odrlOut, grants)
}

func write(path string, v any) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
}
