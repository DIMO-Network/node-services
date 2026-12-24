package main

import (
	"context"
	"fmt"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// decrypter is the part of the KMS client that unwraps the receipt key;
// *kms.Client satisfies it.
type decrypter interface {
	Decrypt(ctx context.Context, in *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// decryptTimeout bounds the call to KMS, retries included. The AWS SDK sets no
// read timeout, so a stalled call would keep a pod from starting without a word.
const decryptTimeout = 15 * time.Second

// awsKMS is a KMS client with the AWS credentials of this process. An empty
// region is the one they come with.
func awsKMS(ctx context.Context, region string) (*kms.Client, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("AWS configuration: %w", err)
	}
	return kms.NewFromConfig(cfg), nil
}

func kmsDecrypter(ctx context.Context) (decrypter, error) { return awsKMS(ctx, "") }

// receiptKey returns the receipt key that cfg names, nil if it names none. It
// asks KMS, through newKMS, only for one that is wrapped.
//
// The seed is in this process's memory from then on, and nowhere else. No error
// repeats any of it.
func receiptKey(ctx context.Context, cfg *config.Settings, newKMS func(context.Context) (decrypter, error)) (didkey.Signer, error) {
	if cfg.WrappedReceiptKey == nil {
		return cfg.ReceiptKey, nil
	}
	ctx, cancel := context.WithTimeout(ctx, decryptTimeout)
	defer cancel()
	api, err := newKMS(ctx)
	if err != nil {
		return nil, fmt.Errorf("RECEIPT_KEY_KMS_CIPHERTEXT: %w", err)
	}
	out, err := api.Decrypt(ctx, &kms.DecryptInput{CiphertextBlob: cfg.WrappedReceiptKey})
	if err != nil {
		return nil, fmt.Errorf("RECEIPT_KEY_KMS_CIPHERTEXT: KMS did not unwrap it: %w", err)
	}
	defer clear(out.Plaintext)
	key, err := config.ReceiptKeyFromSeed(out.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("RECEIPT_KEY_KMS_CIPHERTEXT: %w", err)
	}
	return key, nil
}
