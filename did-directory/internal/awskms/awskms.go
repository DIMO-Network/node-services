// Package awskms opens the keys that somebody has in an AWS KMS of their own, for the
// commands that sign with one. Nothing is asked of AWS before such a key is named.
package awskms

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/kmssigner"
)

// Client is a KMS client with the AWS credentials of this process. An empty region is the
// one they come with.
func Client(ctx context.Context, region string) (*kms.Client, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("AWS configuration: %w", err)
	}
	return kms.NewFromConfig(cfg), nil
}

// Open opens the key that ref names, on the client that newClient makes for its region.
// The text of an error is safe to show: what KMS says is not the command's own.
//
// An ARN names the region of its key. The caller's own may be another, and KMS then
// answers as if there were no such key.
func Open[C kmssigner.API](ctx context.Context, ref string, newClient func(ctx context.Context, region string) (C, error)) (didkey.Signer, error) {
	region := ""
	if a, err := arn.Parse(ref); err == nil {
		region = a.Region
	}
	api, err := newClient(ctx, region)
	if err != nil {
		return nil, signui.Outside(err)
	}
	key, err := kmssigner.New(ctx, api, ref)
	return key, signui.Outside(err)
}
