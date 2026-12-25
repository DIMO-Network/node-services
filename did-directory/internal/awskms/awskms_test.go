package awskms

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/signui/signuitest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/kmssigner"
)

// silent is a KMS that has no key and says so in words of its own.
type silent struct{ kmssigner.API }

func (silent) GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	return nil, errors.New(signuitest.Hostile)
}

func TestOpenAsksTheRegionOfTheARN(t *testing.T) {
	for ref, want := range map[string]string{
		"arn:aws:kms:eu-central-1:111122223333:key/1234": "eu-central-1",
		"alias/mine": "",
		"1234":       "",
	} {
		asked := "nobody"
		_, err := Open(context.Background(), ref, func(_ context.Context, region string) (silent, error) {
			asked = region
			return silent{}, nil
		})
		require.Error(t, err)
		signuitest.Check(t, err.Error())
		assert.Equal(t, want, asked, ref)
	}
	refused := errors.New(signuitest.Hostile)
	_, err := Open(context.Background(), "1234", func(context.Context, string) (silent, error) { return silent{}, refused })
	assert.ErrorIs(t, err, refused)
	signuitest.Check(t, err.Error())
}
