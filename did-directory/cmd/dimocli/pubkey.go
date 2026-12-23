package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

func runPubkey(args []string) {
	fs := flag.NewFlagSet("pubkey", flag.ExitOnError)
	org := fs.Bool("org", false, "print the org's #dimo_org commit signing key instead")
	file := fs.String("pem", "", "a PEM file with a P-256 key, private or public, in place of a DID")
	fs.Parse(args)

	if (*file == "") != (fs.NArg() == 1) || fs.NArg() > 1 || (*org && *file != "") {
		fmt.Fprintln(os.Stderr, "Usage: dimocli pubkey [--org] <did>\n       dimocli pubkey --pem <file>")
		os.Exit(1)
	}

	var didKey string
	var err error
	of := *file
	if of != "" {
		didKey, err = pemPubkey(of)
	} else {
		of = fs.Arg(0)
		didKey, err = pubkeyOf(of, *org)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading key for %s: %v\n", of, err)
		os.Exit(1)
	}

	fmt.Println(didKey)
}

// pemPubkey is the did:key of the P-256 key in the PEM file at path: a private
// key, of which only the public half is used, or a public one. Nothing it returns,
// errors included, has any of the file's content in it.
func pemPubkey(path string) (string, error) {
	rest, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return "", fmt.Errorf("no key in PEM in it")
		}
		var key any
		var err error
		switch block.Type {
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "PUBLIC KEY":
			key, err = x509.ParsePKIXPublicKey(block.Bytes)
		default: // openssl puts the curve's name before the key
			continue
		}
		if err != nil {
			return "", fmt.Errorf("its key can't be read")
		}
		if k, ok := key.(*ecdsa.PrivateKey); ok {
			key = &k.PublicKey
		}
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return "", fmt.Errorf("its key is not a P-256 key")
		}
		return didkey.Encode(pub)
	}
}
