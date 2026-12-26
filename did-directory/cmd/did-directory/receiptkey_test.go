package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeDecrypter unwraps one ciphertext, as KMS does what GenerateDataKey wrapped.
type fakeDecrypter struct {
	ciphertext, plaintext []byte

	calls    int
	deadline bool
	answer   []byte // the plaintext that the caller was given
}

func (f *fakeDecrypter) Decrypt(ctx context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.calls++
	_, f.deadline = ctx.Deadline()
	if !bytes.Equal(in.CiphertextBlob, f.ciphertext) {
		return nil, &types.InvalidCiphertextException{}
	}
	f.answer = bytes.Clone(f.plaintext)
	return &kms.DecryptOutput{Plaintext: f.answer}, nil
}

// receiptKeySettings loads the settings of a registry with those two of the
// receipt key.
func receiptKeySettings(t *testing.T, network, seedFile, ciphertext string) (*config.Settings, error) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "entries.json"), []byte("[]"), 0o600))
	for name, value := range map[string]string{
		"REGISTRY_NETWORK": network, "REGISTRY_ROOT_KEYS": rootPins(t, seeded(t, mldsa.MLDSA87(), 1)),
		"REGISTRY_ENTRIES_FILE": filepath.Join(dir, "entries.json"),
		"RECEIPT_KEY_SEED_FILE": seedFile, "RECEIPT_KEY_KMS_CIPHERTEXT": ciphertext,
	} {
		t.Setenv(name, value)
	}
	return config.LoadConfig("/dev/null")
}

func TestReceiptKeyUnwrap(t *testing.T) {
	ctx := context.Background()
	seed := bytes.Repeat([]byte{0xc3}, 32)
	want := seeded(t, mldsa.MLDSA65(), 0xc3)
	wrapped := []byte("wrapped by a KMS key")
	fake := func(plaintext []byte) *fakeDecrypter {
		return &fakeDecrypter{ciphertext: wrapped, plaintext: plaintext}
	}
	unwrap := func(cfg *config.Settings, f *fakeDecrypter) (didkey.Signer, error) {
		return receiptKey(ctx, cfg, func(context.Context) (decrypter, error) { return f, nil })
	}

	t.Run("on prod", func(t *testing.T) {
		cfg, err := receiptKeySettings(t, "prod", "", base64.StdEncoding.EncodeToString(wrapped)+"\n")
		require.NoError(t, err)
		assert.Nil(t, cfg.ReceiptKey, "nothing unwraps it but the process that signs with it")
		f := fake(seed)
		key, err := unwrap(cfg, f)
		require.NoError(t, err)
		assert.Equal(t, want.DIDKey(), key.DIDKey())
		assert.Equal(t, 1, f.calls)
		assert.True(t, f.deadline, "a stalled call must not hold the start for good")
		assert.Equal(t, make([]byte, 32), f.answer, "no second copy of the seed stays in memory")
	})

	t.Run("wrong length", func(t *testing.T) {
		cfg, err := receiptKeySettings(t, "prod", "", base64.StdEncoding.EncodeToString(wrapped))
		require.NoError(t, err)
		for _, n := range []int{0, 16, 31, 33, 64} {
			plaintext := bytes.Repeat([]byte{0xc3}, n)
			_, err := unwrap(cfg, fake(plaintext))
			require.ErrorContains(t, err, "RECEIPT_KEY_KMS_CIPHERTEXT")
			assert.ErrorContains(t, err, "32 bytes")
			assert.NotContains(t, err.Error(), "c3c3")
			assert.NotContains(t, err.Error(), "195 195")
		}
	})

	t.Run("KMS refuses", func(t *testing.T) {
		cfg, err := receiptKeySettings(t, "prod", "", base64.StdEncoding.EncodeToString([]byte("another")))
		require.NoError(t, err)
		_, err = unwrap(cfg, fake(seed))
		require.ErrorContains(t, err, "RECEIPT_KEY_KMS_CIPHERTEXT")
		var invalid *types.InvalidCiphertextException
		assert.True(t, errors.As(err, &invalid))
	})

	t.Run("not base64", func(t *testing.T) {
		_, err := receiptKeySettings(t, "prod", "", "%%%")
		assert.ErrorContains(t, err, "RECEIPT_KEY_KMS_CIPHERTEXT")
	})

	seedFile := filepath.Join(t.TempDir(), "receipt.seed")
	require.NoError(t, os.WriteFile(seedFile, []byte(hex.EncodeToString(seed)), 0o600))

	t.Run("both settings", func(t *testing.T) {
		_, err := receiptKeySettings(t, "local", seedFile, base64.StdEncoding.EncodeToString(wrapped))
		require.ErrorContains(t, err, "RECEIPT_KEY_SEED_FILE")
		assert.ErrorContains(t, err, "RECEIPT_KEY_KMS_CIPHERTEXT")
	})

	t.Run("seed file on prod", func(t *testing.T) {
		_, err := receiptKeySettings(t, "prod", seedFile, "")
		assert.ErrorContains(t, err, "RECEIPT_KEY_SEED_FILE")
	})

	t.Run("seed file elsewhere", func(t *testing.T) {
		cfg, err := receiptKeySettings(t, "local", seedFile, "")
		require.NoError(t, err)
		key, err := receiptKey(ctx, cfg, func(context.Context) (decrypter, error) { return nil, errors.New("KMS was asked") })
		require.NoError(t, err)
		assert.Equal(t, want.DIDKey(), key.DIDKey())
	})

	t.Run("mirror", func(t *testing.T) {
		t.Setenv("UPSTREAM_URL", "http://directory.example")
		_, err := receiptKeySettings(t, "prod", "", base64.StdEncoding.EncodeToString(wrapped))
		assert.ErrorContains(t, err, "RECEIPT_KEY_KMS_CIPHERTEXT", "a mirror signs no receipts")
	})
}

// A KMS call that never ends must not keep a pod, or the Job, from saying so.
func TestReceiptKeyUnwrapGivesUp(t *testing.T) {
	cfg, err := receiptKeySettings(t, "prod", "", base64.StdEncoding.EncodeToString([]byte("wrapped")))
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = receiptKey(ctx, cfg, func(context.Context) (decrypter, error) { return stuckDecrypter{}, nil })
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

type stuckDecrypter struct{}

func (stuckDecrypter) Decrypt(ctx context.Context, _ *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
