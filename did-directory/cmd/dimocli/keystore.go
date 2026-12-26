package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// KeyEntry represents a stored key in the keystore.
type KeyEntry struct {
	DID              string `json:"did"`
	Curve            string `json:"curve"`
	PrivateKeyBase64 string `json:"privateKeyBase64"`
	CreatedAt        string `json:"createdAt"`
	// DIDKey is the public half of an ML-DSA key (writePQKey), empty for others.
	DIDKey string `json:"didKey,omitempty"`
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
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	return writeEntry(path, KeyEntry{DID: did, Curve: key.Curve.Params().Name, PrivateKeyBase64: base64.StdEncoding.EncodeToString(pkcs8Bytes)})
}

// writeK1Key stores a secp256k1 key as a KeyEntry at path.
func writeK1Key(path, did string, key *secp256k1.PrivateKey) error {
	return writeEntry(path, KeyEntry{DID: did, Curve: curveSecp256k1, PrivateKeyBase64: base64.StdEncoding.EncodeToString(key.Serialize())})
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
	if err := writeSecretFile(path, data); err != nil {
		return fmt.Errorf("write key file: %w", err)
	}
	return nil
}

// LoadKey reads a private key from the keystore.
func LoadKey(did string) (*ecdsa.PrivateKey, error) {
	return readKey(keyFilePath(did))
}

// readKey parses the KeyEntry at path, which must hold a P-256 key.
func readKey(path string) (*ecdsa.PrivateKey, error) {
	s, err := readSigner(path)
	if err != nil {
		return nil, err
	}
	if s.key == nil {
		return nil, fmt.Errorf("%s holds a key of another kind (%s); this needs a P-256 one", path, s.Algorithm())
	}
	return s.key, nil
}

// readSigner parses the KeyEntry at path: a P-256 key, a secp256k1 one, or an ML-DSA one.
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

	if params, ok := mldsaParams(entry.Curve); ok {
		s, err := newSeedSigner(params, keyBytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if s.DIDKey() != entry.DIDKey {
			return nil, fmt.Errorf("%s is damaged: its seed does not make the key it names", path)
		}
		return s, nil
	}
	if entry.Curve == curveSecp256k1 {
		if len(keyBytes) != 32 {
			return nil, fmt.Errorf("secp256k1 key in %s is not 32 bytes", path)
		}
		return newK1FileSigner(secp256k1.PrivKeyFromBytes(keyBytes)), nil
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
	if err := writeSecretFile(openingFilePath(did), data); err != nil {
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

// mldsaParams returns the parameters of an ML-DSA algorithm that a DID can use, which is
// also the curve its KeyEntry names.
func mldsaParams(alg string) (params mldsa.Parameters, ok bool) {
	switch alg {
	case didkey.AlgMLDSA65:
		return mldsa.MLDSA65(), true
	case didkey.AlgMLDSA87:
		return mldsa.MLDSA87(), true
	default:
		return params, false
	}
}

func newSeedSigner(params mldsa.Parameters, seed []byte) (*fileSigner, error) {
	key, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf("not an %s seed", params) // Its own error could say more of the seed.
	}
	s, err := didkey.NewMLDSASigner(key)
	if err != nil {
		return nil, err
	}
	return &fileSigner{Signer: s, seed: seed}, nil
}

// writePQKey stores an ML-DSA key in a new file at path, as a KeyEntry whose
// PrivateKeyBase64 is the 32-byte seed. It belongs to no DID yet. It reads the file back,
// and returns the key's did:key.
func writePQKey(path string, key *mldsa.PrivateKey) (string, error) {
	pub, err := didkey.FromMLDSA(key.PublicKey())
	if err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(KeyEntry{Curve: pub.Algorithm(), PrivateKeyBase64: base64.StdEncoding.EncodeToString(key.Bytes()),
		CreatedAt: time.Now().UTC().Format(time.RFC3339), DIDKey: pub.DIDKey()}, "", "  ")
	if err != nil {
		return "", err
	}
	if err := createFile(path, append(data, '\n')); err != nil {
		return "", err
	}
	back, err := readSigner(path)
	if err != nil {
		return "", err
	}
	return back.DIDKey(), nil
}
