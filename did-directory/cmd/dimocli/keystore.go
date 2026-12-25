package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// KeyEntry represents a stored key in the keystore.
type KeyEntry struct {
	DID              string `json:"did"`
	Curve            string `json:"curve"`
	PrivateKeyBase64 string `json:"privateKeyBase64"`
	CreatedAt        string `json:"createdAt"`
}

func keystoreDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".dimo", "keys")
}

func keyFilePath(did string) string {
	// Strip "did:dimo:" prefix for the filename.
	name := strings.TrimPrefix(did, "did:dimo:")
	return filepath.Join(keystoreDir(), name+".json")
}

// SaveKey stores a private key to the keystore.
func SaveKey(did string, key *ecdsa.PrivateKey) error {
	return writeKey(keyFilePath(did), did, key)
}

// writeKey stores key as a KeyEntry at path, creating the keystore directory.
func writeKey(path, did string, key *ecdsa.PrivateKey) error {
	return writeSigner(path, did, &fileSigner{key: key})
}

// writeK1Key stores a secp256k1 key as a KeyEntry at path.
func writeK1Key(path, did string, key *secp256k1.PrivateKey) error {
	return writeSigner(path, did, &fileSigner{k1: key})
}

func writeSigner(path, did string, s *fileSigner) error {
	entry, err := entryOf(did, s)
	if err != nil {
		return err
	}
	return writeEntry(path, entry)
}

// entryOf is s's key as the keystore has it.
func entryOf(did string, s *fileSigner) (KeyEntry, error) {
	if s.k1 != nil {
		return KeyEntry{DID: did, Curve: curveSecp256k1, PrivateKeyBase64: base64.StdEncoding.EncodeToString(s.k1.Serialize())}, nil
	}
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(s.key)
	if err != nil {
		return KeyEntry{}, fmt.Errorf("marshal private key: %w", err)
	}
	return KeyEntry{DID: did, Curve: s.key.Curve.Params().Name, PrivateKeyBase64: base64.StdEncoding.EncodeToString(pkcs8Bytes)}, nil
}

func writeEntry(path string, entry KeyEntry) error {
	if err := os.MkdirAll(keystoreDir(), 0700); err != nil {
		return fmt.Errorf("create keystore dir: %w", err)
	}
	entry.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal key entry: %w", err)
	}
	if err := replaceSecretFile(path, data); err != nil {
		return fmt.Errorf("write key file: %w", err)
	}
	return nil
}

// LoadKey reads a private key, which must be P-256, from the keystore. What an earlier run
// left is settled first, with the directory of DIRECTORY_URL.
func LoadKey(did string) (*ecdsa.PrivateKey, error) {
	if err := settle(context.Background(), nil, did); err != nil {
		return nil, err
	}
	return readKey(keyFilePath(did))
}

// readKey parses the KeyEntry at path, which must hold a P-256 key.
func readKey(path string) (*ecdsa.PrivateKey, error) {
	s, err := readSigner(path)
	if err != nil {
		return nil, err
	}
	if s.key == nil {
		return nil, fmt.Errorf("%s holds a secp256k1 key; this needs a P-256 one", path)
	}
	return s.key, nil
}

// readSigner parses the KeyEntry at path: a P-256 key, or a secp256k1 one.
func readSigner(path string) (*fileSigner, error) {
	data, err := readSecretFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file %s: %w", path, err)
	}

	var entry KeyEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, fmt.Errorf("unmarshal key entry: %w", err)
	}

	keyBytes, err := base64.StdEncoding.DecodeString(entry.PrivateKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("decode private key base64: %w", err)
	}

	if entry.Curve == curveSecp256k1 {
		if len(keyBytes) != 32 {
			return nil, fmt.Errorf("secp256k1 key in %s is not 32 bytes", path)
		}
		k := secp256k1.PrivKeyFromBytes(keyBytes)
		return &fileSigner{k1: k, didKey: dimocrypto.FromSecp256k1(k.PubKey()).DIDKey()}, nil
	}

	// Try PKCS8 first.
	parsed, err := x509.ParsePKCS8PrivateKey(keyBytes)
	if err == nil {
		ecKey, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key is not ECDSA")
		}
		return newFileSigner(ecKey)
	}

	// Fallback: try raw 32-byte scalar for P-256.
	if len(keyBytes) == 32 {
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), keyBytes)
		if err != nil {
			return nil, fmt.Errorf("parse raw private key: %w", err)
		}
		return newFileSigner(key)
	}

	return nil, fmt.Errorf("unable to parse private key")
}

func openingFilePath(did string) string {
	name := strings.TrimPrefix(did, "did:dimo:")
	return filepath.Join(keystoreDir(), name+".control.json")
}

// SaveOpening stores the private opening of a controlled DID's commitment.
// It stands in for the controller's network.dimo.org.vehicleControl record.
func SaveOpening(did string, o control.Opening) error {
	if err := os.MkdirAll(keystoreDir(), 0700); err != nil {
		return fmt.Errorf("create keystore dir: %w", err)
	}
	data, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal opening: %w", err)
	}
	if err := replaceSecretFile(openingFilePath(did), data); err != nil {
		return fmt.Errorf("write opening file: %w", err)
	}
	return nil
}

// LoadOpening reads the private opening of a controlled DID's commitment.
func LoadOpening(did string) (*control.Opening, error) {
	path := openingFilePath(did)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read opening file %s: %w", path, err)
	}
	var o control.Opening
	if err := json.Unmarshal(data, &o); err != nil {
		return nil, fmt.Errorf("unmarshal opening: %w", err)
	}
	return &o, nil
}

func dpopKeyFilePath(did string) string {
	name := strings.TrimPrefix(did, "did:dimo:")
	return filepath.Join(keystoreDir(), name+".dpop.json")
}

// SaveDPoPKey stores the P-256 key a Turnkey-rooted DID's tokens are bound to.
// It signs DPoP proofs only; the DID's own key stays in Turnkey.
func SaveDPoPKey(did string, key *ecdsa.PrivateKey) error {
	return writeKey(dpopKeyFilePath(did), did, key)
}

// LoadDPoPKey reads the key SaveDPoPKey stored.
func LoadDPoPKey(did string) (*ecdsa.PrivateKey, error) {
	return readKey(dpopKeyFilePath(did))
}
