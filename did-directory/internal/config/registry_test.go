package config

import (
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/require"
)

// rootKeysJSON is REGISTRY_ROOT_KEYS with one pin, on a key of seed bytes b.
func rootKeysJSON(b byte) string {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), []byte(strings.Repeat(string(rune(b)), 32)))
	if err != nil {
		panic(err)
	}
	pub, err := didkey.FromMLDSA(key.PublicKey())
	if err != nil {
		panic(err)
	}
	raw, err := json.Marshal([]did.RootPin{{Key: pub.DIDKey(), FromN: 1}})
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func file(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// Without root keys a process could not tell the registry's entries from
// anyone's, so neither a registry nor a mirror starts.
func TestLoadConfigRootKeys(t *testing.T) {
	for name, upstream := range map[string]string{"registry": "", "mirror": "http://directory.example"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("UPSTREAM_URL", upstream)
			t.Setenv("REGISTRY_ROOT_KEYS", rootKeysJSON(1))
			s, err := LoadConfig("/dev/null")
			require.NoError(t, err)
			require.Len(t, s.RootPins, 1)
			inline := s.RootPins

			path := file(t, rootKeysJSON(2)+"\n")
			t.Setenv("REGISTRY_ROOT_KEYS_FILE", path)
			_, err = LoadConfig("/dev/null")
			require.ErrorContains(t, err, "REGISTRY_ROOT_KEYS", "both are set, and only one can hold")

			t.Setenv("REGISTRY_ROOT_KEYS", "")
			s, err = LoadConfig("/dev/null")
			require.NoError(t, err)
			require.Len(t, s.RootPins, 1)
			require.NotEqual(t, inline, s.RootPins)

			t.Setenv("REGISTRY_ROOT_KEYS_FILE", filepath.Join(t.TempDir(), "none"))
			_, err = LoadConfig("/dev/null")
			require.ErrorContains(t, err, "REGISTRY_ROOT_KEYS_FILE")

			t.Setenv("REGISTRY_ROOT_KEYS_FILE", "")
			_, err = LoadConfig("/dev/null")
			require.ErrorContains(t, err, "REGISTRY_ROOT_KEYS")
			for _, bad := range []string{"[]", "null", "{}", `[{"key":"did:key:z","fromN":1}]`} {
				t.Setenv("REGISTRY_ROOT_KEYS", bad)
				_, err = LoadConfig("/dev/null")
				require.ErrorContains(t, err, "REGISTRY_ROOT_KEYS", bad)
			}
		})
	}
}

// A receipt seed in a file is for registries outside AWS. No answer about it
// repeats what the file holds.
func TestLoadConfigReceiptKeySeedFile(t *testing.T) {
	seed := strings.Repeat("c3", 31) + "f7"
	t.Setenv("RECEIPT_KEY_SEED_FILE", file(t, seed+"\n"))
	_, err := LoadConfig("/dev/null")
	require.ErrorContains(t, err, "RECEIPT_KEY_SEED_FILE")
	require.ErrorContains(t, err, "prod", "TestMain names the network prod")

	t.Setenv("REGISTRY_NETWORK", "const1")
	s, err := LoadConfig("/dev/null")
	require.NoError(t, err)
	raw, err := hex.DecodeString(seed)
	require.NoError(t, err)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), raw)
	require.NoError(t, err)
	want, err := didkey.NewMLDSASigner(key)
	require.NoError(t, err)
	require.Equal(t, want.DIDKey(), s.ReceiptKey.DIDKey())

	t.Setenv("UPSTREAM_URL", "http://directory.example")
	_, err = LoadConfig("/dev/null")
	require.ErrorContains(t, err, "RECEIPT_KEY_SEED_FILE", "a mirror signs nothing")
	t.Setenv("UPSTREAM_URL", "")

	for name, bad := range map[string]string{
		"short": seed[2:], "long": seed + "00", "odd": seed[1:], "not hex": strings.Repeat("zq", 32), "empty": "", "two lines": seed + "\n" + seed,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("RECEIPT_KEY_SEED_FILE", file(t, bad))
			_, err := LoadConfig("/dev/null")
			require.ErrorContains(t, err, "RECEIPT_KEY_SEED_FILE")
			require.NotContains(t, err.Error(), "c3")
			require.NotContains(t, err.Error(), "'z'")
		})
	}
	t.Setenv("RECEIPT_KEY_SEED_FILE", filepath.Join(t.TempDir(), "none"))
	_, err = LoadConfig("/dev/null")
	require.ErrorContains(t, err, "RECEIPT_KEY_SEED_FILE")
}

// A registry that knows of no list, or cannot read it, does not start: what holds
// its writes back until the entries are in force would be missing. A mirror gets
// the entries from the registry and needs no list.
func TestLoadConfigRegistryEntriesFile(t *testing.T) {
	t.Setenv("REGISTRY_ENTRIES_FILE", "")
	_, err := LoadConfig("/dev/null")
	require.ErrorContains(t, err, "REGISTRY_ENTRIES_FILE")
	t.Setenv("UPSTREAM_URL", "http://directory.example")
	s, err := LoadConfig("/dev/null")
	require.NoError(t, err)
	require.Empty(t, s.RegistryEntries)
	t.Setenv("UPSTREAM_URL", "")

	fx := storetest.New(t)
	list := []did.SignedEntry{fx.First, fx.Sign(did.KindSunset, storetest.Ptr("2030-01-01T00:00:00Z"), nil, nil)}
	raw, err := json.Marshal(list)
	require.NoError(t, err)
	t.Setenv("REGISTRY_ENTRIES_FILE", file(t, string(raw)))
	s, err = LoadConfig("/dev/null")
	require.NoError(t, err)
	require.Equal(t, list, s.RegistryEntries)

	// A new deployment's list is empty until entry 1 is signed. The store takes
	// no write under it.
	t.Setenv("REGISTRY_ENTRIES_FILE", file(t, "[]"))
	s, err = LoadConfig("/dev/null")
	require.NoError(t, err)
	require.Empty(t, s.RegistryEntries)

	for _, path := range []string{filepath.Join(t.TempDir(), "none"), file(t, ""), file(t, "null"), file(t, string(raw[:len(raw)-1])), file(t, `[{"entry":{}}]`)} {
		t.Setenv("REGISTRY_ENTRIES_FILE", path)
		_, err = LoadConfig("/dev/null")
		require.ErrorContains(t, err, "REGISTRY_ENTRIES_FILE")
	}
}
