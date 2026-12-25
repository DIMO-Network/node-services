// Command didvectors writes the golden DID operation vectors as JSON.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
)

// vectorFile is one file didvectors writes: its flag, its default path from
// the module root, and what goes in it.
type vectorFile struct {
	flag, path, usage string
	generate          func() (any, error)
}

var files = []vectorFile{
	{"out", "testdata/vectors/did-ops.json", "DID operation vectors output file",
		func() (any, error) { return did.GenerateVectors() }},
	{"control-out", "testdata/vectors/control.json", "control commitment vectors output file",
		func() (any, error) { return control.GenerateVectors() }},
	{"odrl-out", "testdata/vectors/odrl.json", "ODRL grant vectors output file",
		func() (any, error) { return odrl.GenerateVectors() }},
	{"control-state-out", "testdata/vectors/control-state.json", "resolved control state vectors output file",
		func() (any, error) { return did.GenerateControlStateVectors() }},
	{"pq-ops-out", "testdata/vectors/pq-ops.json", "post-quantum operation vectors output file",
		func() (any, error) { return did.GeneratePQVectors() }},
	{"pq-replay-out", "testdata/vectors/pq-replay.json", "replay vectors output file",
		func() (any, error) { return did.GenerateReplayVectors() }},
}

func main() {
	paths := make([]*string, len(files))
	for i, f := range files {
		paths[i] = flag.String(f.flag, f.path, f.usage)
	}
	flag.Parse()

	// Everything is generated before anything is written, so a generator that
	// fails leaves the files as they were.
	out := make([][]byte, len(files))
	for i, f := range files {
		data, err := render(f)
		if err != nil {
			log.Fatalf("%s: %v", f.path, err)
		}
		out[i] = data
	}
	for i := range files {
		if err := os.WriteFile(*paths[i], out[i], 0o644); err != nil {
			log.Fatal(err)
		}
	}
}

// render is f's content as written: indented JSON and a final newline.
func render(f vectorFile) ([]byte, error) {
	v, err := f.generate()
	if err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
