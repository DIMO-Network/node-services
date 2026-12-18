package convert

import (
	"testing"

	"github.com/DIMO-Network/cloudevent"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateAndSetContentType(t *testing.T) {
	tests := []struct {
		name                string
		inputContentType    string
		isBase64            bool
		expectedContentType string
		expectError         bool
	}{
		{
			name:                "data event empty defaults to application/json",
			inputContentType:    "",
			isBase64:            false,
			expectedContentType: "application/json",
		},
		{
			name:                "data event with application/json passes",
			inputContentType:    "application/json",
			isBase64:            false,
			expectedContentType: "application/json",
		},
		{
			name:             "data event with image/png is rejected",
			inputContentType: "image/png",
			isBase64:         false,
			expectError:      true,
		},
		{
			name:             "data event with arbitrary type is rejected",
			inputContentType: "text/plain",
			isBase64:         false,
			expectError:      true,
		},
		{
			name:             "data_base64 event with empty content type is rejected",
			inputContentType: "",
			isBase64:         true,
			expectError:      true,
		},
		{
			name:                "data_base64 event with image/png passes",
			inputContentType:    "image/png",
			isBase64:            true,
			expectedContentType: "image/png",
		},
		{
			name:                "data_base64 event with image/jpeg passes",
			inputContentType:    "image/jpeg",
			isBase64:            true,
			expectedContentType: "image/jpeg",
		},
		{
			name:                "data_base64 event with application/pdf passes",
			inputContentType:    "application/pdf",
			isBase64:            true,
			expectedContentType: "application/pdf",
		},
		{
			name:                "data_base64 event with application/json passes",
			inputContentType:    "application/json",
			isBase64:            true,
			expectedContentType: "application/json",
		},
		{
			name:             "data_base64 event with non-whitelisted type is rejected",
			inputContentType: "text/plain",
			isBase64:         true,
			expectError:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hdr := &cloudevent.CloudEventHeader{DataContentType: tt.inputContentType}
			err := validateAndSetContentType(hdr, tt.isBase64)
			if tt.expectError {
				require.Error(t, err)
				require.ErrorIs(t, err, ErrValidation)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expectedContentType, hdr.DataContentType)
		})
	}
}

func TestValidateHeadersAndSetDefaults(t *testing.T) {
	const source = "did:dimo:relay"
	const subject = "did:dimo:car"

	t.Run("fills defaults and sets the source", func(t *testing.T) {
		hdr := cloudevent.CloudEventHeader{Producer: subject, Type: cloudevent.TypeStatus}
		require.NoError(t, ValidateHeadersAndSetDefaults(&hdr, source, "default-id", false))
		assert.Equal(t, source, hdr.Source)
		assert.Equal(t, subject, hdr.Subject, "subject defaults to producer")
		assert.Equal(t, "default-id", hdr.ID)
		assert.Equal(t, "1.0", hdr.SpecVersion)
		assert.Equal(t, "application/json", hdr.DataContentType)
		assert.False(t, hdr.Time.IsZero())
	})

	t.Run("rejects an invalid identifier", func(t *testing.T) {
		hdr := cloudevent.CloudEventHeader{Subject: "did:dimo:car?x=<y>", Producer: subject, Type: cloudevent.TypeStatus}
		err := ValidateHeadersAndSetDefaults(&hdr, source, "id", false)
		require.ErrorIs(t, err, ErrValidation)
	})

	t.Run("rejects a header over the size cap", func(t *testing.T) {
		big := make([]string, 0, 200)
		for range 200 {
			big = append(big, "tag-tag-tag-tag-tag-tag-tag-tag-tag-tag-tag-tag")
		}
		hdr := cloudevent.CloudEventHeader{Subject: subject, Producer: subject, Type: cloudevent.TypeStatus, Tags: big}
		err := ValidateHeadersAndSetDefaults(&hdr, source, "id", false)
		require.ErrorIs(t, err, ErrValidation)
		assert.Contains(t, err.Error(), "header size")
	})
}
