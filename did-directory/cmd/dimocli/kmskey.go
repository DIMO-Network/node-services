package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/kmssigner"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// awsKMS is a KMS client with the AWS credentials of this process. An empty region is
// the one they come with.
func awsKMS(ctx context.Context, region string) (kmssigner.API, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("AWS configuration: %w", err)
	}
	return kms.NewFromConfig(cfg), nil
}

// heldKey is a key that this process can sign with, from a file or in KMS.
type heldKey struct {
	didkey.Signer
	seed []byte // an ML-DSA key's from a file, nil for any other
}

// SignDomain is the Signer's. What KMS says when it does not sign is not dimocli's text.
func (k *heldKey) SignDomain(ctx context.Context, domain string, msg []byte) (string, error) {
	sig, err := k.Signer.SignDomain(ctx, domain, msg)
	return sig, signui.Outside(err)
}

// signerFlags name the one key that a command signs with.
type signerFlags struct{ file, kms string }

func bindSignerFlags(fs *flag.FlagSet, whose string) *signerFlags {
	f := &signerFlags{}
	fs.StringVar(&f.file, "key-file", "", whose+": a key file (dimocli pq keygen makes one)")
	fs.StringVar(&f.kms, "kms-key", "", whose+": a key in your own AWS KMS, by its ARN. KMS is sent a hash of what this command shows, and nothing else")
	return f
}

func (f *signerFlags) check() error {
	if (f.file == "") == (f.kms == "") {
		return errors.New("the key to sign with is required: --key-file or --kms-key, one of the two")
	}
	return nil
}

// open returns the key that f names.
func (t *signTool) open(ctx context.Context, f *signerFlags) (*heldKey, error) {
	if f.kms != "" {
		return t.kmsKey(ctx, f.kms)
	}
	return fileKey(f.file)
}

// openPQ is open for a command that signs with a post-quantum key alone.
func (t *signTool) openPQ(ctx context.Context, f *signerFlags) (*heldKey, error) {
	key, err := t.open(ctx, f)
	if err != nil {
		return nil, err
	}
	return key, checkPQ(key.DIDKey())
}

func fileKey(path string) (*heldKey, error) {
	s, err := readSigner(path)
	if err != nil {
		return nil, signui.Outside(err)
	}
	return &heldKey{Signer: s, seed: s.seed}, nil
}

// kmsKey opens a key in KMS. The client is made here and nowhere else, so a command
// without --kms-key needs no AWS account.
func (t *signTool) kmsKey(ctx context.Context, ref string) (*heldKey, error) {
	// An ARN names its region. The caller's own may be another, and KMS then answers as
	// if there were no such key.
	region := ""
	if a, err := arn.Parse(ref); err == nil {
		region = a.Region
	}
	api, err := t.kms(ctx, region)
	if err != nil {
		return nil, signui.Outside(err)
	}
	s, err := kmssigner.New(ctx, api, ref)
	if err != nil {
		return nil, signui.Outside(err)
	}
	return &heldKey{Signer: s}, nil
}

// checkPQ refuses a did:key that is not an ML-DSA key's.
func checkPQ(key string) error {
	pub, err := didkey.Decode(key)
	if err != nil {
		return fmt.Errorf("%s is no did:key: %w", signui.DescribeKey(key), signui.Outside(err))
	}
	if !pub.IsPostQuantum() {
		return fmt.Errorf("%s is a classical key: this takes an ML-DSA-65 or an ML-DSA-87 one", signui.DescribeKey(key))
	}
	return nil
}

// newPQKey is a post-quantum key that a command puts on a DID, or commits it to.
type newPQKey struct {
	did  string   // its did:key
	held *heldKey // nil for one that was given as a did:key alone
}

// newKeyFlags name the keys that a command puts on a DID. One key may be named twice:
// by its did:key, and by the file or the KMS id that shows that somebody has it.
type newKeyFlags struct{ keys, files, refs repeated }

func bindNewKeyFlags(fs *flag.FlagSet) *newKeyFlags {
	f := &newKeyFlags{}
	fs.Var(&f.keys, "key", "a post-quantum did:key, repeated for more than one. That somebody can sign with it is not checked, unless --key-file or --kms-key names it too")
	fs.Var(&f.files, "key-file", "a post-quantum key by its key file, which is tested; repeated for more than one")
	fs.Var(&f.refs, "kms-key", "a post-quantum key in your own AWS KMS by its ARN, which is tested; repeated for more than one")
	return f
}

// newKeys returns the keys that f names, in that order, each once. It has every key it
// can open sign something.
func (t *signTool) newKeys(ctx context.Context, f *newKeyFlags) ([]newPQKey, error) {
	var keys []newPQKey
	add := func(k newPQKey) error {
		if err := checkPQ(k.did); err != nil {
			return err
		}
		if k.held != nil {
			if err := proveHeld(ctx, k.held); err != nil {
				return err
			}
		}
		for i := range keys {
			if keys[i].did == k.did {
				if keys[i].held == nil || k.held != nil && k.held.seed != nil {
					keys[i].held = k.held
				}
				return nil
			}
		}
		keys = append(keys, k)
		return nil
	}
	for _, key := range f.keys {
		if err := add(newPQKey{did: key}); err != nil {
			return nil, err
		}
	}
	for _, path := range f.files {
		held, err := fileKey(path)
		if err != nil {
			return nil, err
		}
		if err := add(newPQKey{held.DIDKey(), held}); err != nil {
			return nil, err
		}
	}
	for _, ref := range f.refs {
		held, err := t.kmsKey(ctx, ref)
		if err != nil {
			return nil, err
		}
		if err := add(newPQKey{held.DIDKey(), held}); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

// proveHeld has key sign a random nonce, and checks the signature. A DID that depends on
// a key which does not sign is lost.
func proveHeld(ctx context.Context, key *heldKey) error {
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce) // It never fails.
	sig, err := key.SignDomain(ctx, didkey.DomainKeyProof, nonce)
	if err != nil {
		return fmt.Errorf("the key %s does not sign: %w", signui.DescribeKey(key.DIDKey()), err)
	}
	pub, err := didkey.Decode(key.DIDKey())
	if err != nil {
		return err
	}
	if err := pub.VerifyDomain(didkey.DomainKeyProof, nonce, sig); err != nil {
		return fmt.Errorf("the key %s does not sign: %w", signui.DescribeKey(key.DIDKey()), err)
	}
	return nil
}

// untested says which of keys nobody has shown to sign, "" if none.
func untested(keys []newPQKey) string {
	var out []string
	for _, k := range keys {
		if k.held == nil {
			out = append(out, "  "+signui.DescribeKey(k.did))
		}
	}
	if out == nil {
		return ""
	}
	return "NOT CHECKED: that anybody has the private half of these keys, which were given as a did:key alone.\n" +
		strings.Join(out, "\n") + "\nA key that nobody has is worth nothing to the DID. Its holder can show that they have it with dimocli pq prove."
}
