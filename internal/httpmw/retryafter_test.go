package httpmw

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestParseRetryAfter(t *testing.T) {
	for header, seconds := range map[string]int{
		"": 1, "0": 1, "-5": 1, "7": 7, " 7 ": 7, "60": 60, "61": 60, "1000000000000": 60,
		"9223372036854775807": 60, "99999999999999999999999": 60, "-99999999999999999999999": 1,
		"soon": 1, "1.5": 1, "Wed, 21 Oct 2065 07:28:00 GMT": 1,
	} {
		assert.Equal(t, time.Duration(seconds)*time.Second, ParseRetryAfter(header), "%q", header)
	}
}
