package repositories

import (
	"fmt"
	"strconv"

	"github.com/DIMO-Network/node-services/dq/internal/graph/model"
	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
)

// defaultMaxSignalResponseBytes is the signals response size cap when no
// WithMaxSignalResponseBytes option is given (config.DefaultMaxSignalResponseBytes).
const defaultMaxSignalResponseBytes = 10_000_000

// JSON sizes gqlgen writes for a signals response; the estimate matches the
// real output within about 1%. Locations count all three subfields of the
// GraphQL Location type (latitude, longitude, hdop), so a query that selects
// fewer is overestimated.
const (
	bucketJSONBytes   = len(`{"timestamp":"2026-12-17T00:00:00Z"},`)
	fieldJSONBytes    = len(`,"":`)
	nullJSONBytes     = len(`null`)
	locationJSONBytes = len(`{"latitude":,"longitude":,"hdop":}`)
	stringQuoteBytes  = len(`""`)
)

// floatJSONLen is the length of v as gqlgen writes it (%g).
func floatJSONLen(buf *[]byte, v float64) int {
	*buf = strconv.AppendFloat((*buf)[:0], v, 'g', -1, 64)
	return len(*buf)
}

// emptySignalBucketJSONBytes is the JSON size of one bucket in which every
// requested field is null.
func emptySignalBucketJSONBytes(args *model.AggregatedSignalArgs) int {
	n := bucketJSONBytes
	for _, a := range args.FloatArgs {
		n += len(a.Alias) + fieldJSONBytes + nullJSONBytes
	}
	for _, a := range args.StringArgs {
		n += len(a.Alias) + fieldJSONBytes + nullJSONBytes
	}
	for _, a := range args.LocationArgs {
		n += len(a.Alias) + fieldJSONBytes + nullJSONBytes
	}
	return n
}

func signalResponseTooLarge(limit int) error {
	return ValidationError(fmt.Sprintf("query response would be over %g MB of JSON: %s", float64(limit)/1e6, duck.NarrowQueryHint))
}
