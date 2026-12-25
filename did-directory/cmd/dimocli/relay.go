package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/relaycert"
)

const relayUsage = "usage: dimocli relay cert --node <host> --did <did> --out <dir>"

// runRelay is dimocli relay. cert is the relay's side of a node, for a relay not
// written in Go: one that is uses pkg/relaycert, which also renews. connect,
// status and disconnect are a fleet's side of DIMO's own relay
// (relay_vehicles.go).
func runRelay(args []string) {
	if len(args) > 0 && (args[0] == "connect" || args[0] == "status" || args[0] == "disconnect") {
		if err := runRelayVehicles(args[0], args[1:]); err != nil {
			fatal(err)
		}
		return
	}
	if len(args) == 0 || args[0] != "cert" {
		fmt.Fprintln(os.Stderr, relayUsage+"\n"+relayVehiclesUsage)
		os.Exit(1)
	}
	fs := flag.NewFlagSet("relay cert", flag.ExitOnError)
	node := fs.String("node", "", "the node's hostname, e.g. nodes.example.com")
	didFlag := fs.String("did", "", "the relay's DID (its P-256 key is in the keystore)")
	out := fs.String("out", "", "directory to write relay.crt, relay.key and din-ca.crt to")
	fs.Parse(args[1:])
	if *node == "" || *didFlag == "" || *out == "" {
		fmt.Fprintln(os.Stderr, relayUsage)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := executeRelayCert(ctx, &http.Client{Timeout: 30 * time.Second}, *node, *didFlag, *out, os.Stdout); err != nil {
		fatal(err)
	}
}

// executeRelayCert enrols didStr at the node and writes the certificate chain,
// its key and the root to verify din by into dir. A failure leaves the files of
// an earlier run as they were.
func executeRelayCert(ctx context.Context, hc *http.Client, host, didStr, dir string, out io.Writer) error {
	signer, err := loadSigner(ctx, nil, didStr)
	if err != nil {
		return err
	}
	if signer.key == nil {
		return fmt.Errorf("a relay signs with P-256, and the key of %s is secp256k1", didStr)
	}
	node, err := relaycert.Discover(ctx, hc, host)
	if err != nil {
		return err
	}
	cert, err := relaycert.Enrol(ctx, hc, relaycert.Identity{DID: didStr, Key: signer.key}, node)
	if errors.Is(err, relaycert.ErrNotAccepted) {
		return fmt.Errorf("%w; its owner has to add %s to the node's relays", err, didStr)
	}
	if err != nil {
		return err
	}
	if err := writeRelayFiles(dir, cert, node.DinRootPEM); err != nil {
		return err
	}
	fmt.Fprintf(out, "Certificate for %s, valid until %s, written to %s\n", didStr, cert.Leaf.NotAfter.UTC().Format(time.RFC3339), dir)
	fmt.Fprintf(out, "Send events to %s with relay.crt and relay.key, trusting din-ca.crt\n", node.Din)
	return nil
}

func writeRelayFiles(dir string, cert *tls.Certificate, dinRoot string) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return err
	}
	var chain []byte
	for _, der := range cert.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"din-ca.crt", []byte(dinRoot), 0o644},
		{"relay.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600},
		{"relay.crt", chain, 0o644},
	}
	// Every file is written in full before the first is put in place, so a full
	// disk cannot leave a new key beside an old certificate.
	for _, f := range files {
		tmp := filepath.Join(dir, "."+f.name+".new")
		defer func() { _ = os.Remove(tmp) }()
		if err := writeSecretFile(tmp, f.data); err != nil {
			return err
		}
		if err := os.Chmod(tmp, f.mode); err != nil {
			return err
		}
	}
	for _, f := range files {
		if err := os.Rename(filepath.Join(dir, "."+f.name+".new"), filepath.Join(dir, f.name)); err != nil {
			return err
		}
	}
	return nil
}
