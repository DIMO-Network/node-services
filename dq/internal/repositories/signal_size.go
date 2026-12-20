package repositories

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/dq/internal/graph/model"
	"github.com/DIMO-Network/node-services/dq/internal/opbudget"
	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
)

// JSON sizes gqlgen writes for a signals response. The estimate matches the
// real output within about 1%.
const (
	objectJSONBytes = len(`{}`)
	commaJSONBytes  = len(`,`)
	// keyJSONBytes is the quotes and colon around a field's alias.
	keyJSONBytes  = len(`"":`)
	nullJSONBytes = len(`null`)
	// maxFloatJSONBytes bounds a float64 as gqlgen writes it
	// (-2.2250738585072014e-308). Used for H3-approximated coordinates, whose
	// value the resolver computes later.
	maxFloatJSONBytes = 24
)

// Names of the non-signal fields a signals bucket or location can select.
const (
	timestampField = "timestamp"
	typenameField  = "__typename"
	latitudeField  = "latitude"
	longitudeField = "longitude"
	hdopField      = "hdop"
)

var (
	signalAggregationsTypenameBytes = stringJSONLen("SignalAggregations")
	locationTypenameBytes           = stringJSONLen("Location")
)

// bucketShape is the JSON cost of one SignalAggregations bucket for the
// fields the caller selected.
type bucketShape struct {
	// fixed is the bucket's braces, trailing comma, keys, __typename values
	// and a null for every signal field.
	fixed int
	// timestamps is how many times the bucket timestamp is selected.
	timestamps int
	// cells is how many signal fields the bucket carries, nulls included.
	// gqlgen holds about 1.5 KB of heap for each while it builds the
	// response, so buckets × cells is what one response costs in memory.
	cells int
	// locations is the selected shape of each location signal, by alias.
	locations map[string]locationShape
}

// locationShape is the JSON cost of one Location value for its selection.
type locationShape struct {
	// fixed is the braces, commas, keys and __typename values.
	fixed          int
	lat, lon, hdop int
	// approximate marks currentLocationApproximateCoordinates, whose
	// coordinates the resolver replaces with an H3 cell center.
	approximate bool
}

// fullLocationShape selects latitude, longitude and hdop once each.
var fullLocationShape = locationShape{
	fixed: len(`{"latitude":,"longitude":,"hdop":}`),
	lat:   1, lon: 1, hdop: 1,
}

// bucketBytes is the JSON size of a bucket at ts in which every signal is null.
func (s bucketShape) bucketBytes(buf *[]byte, ts time.Time) int {
	if s.timestamps == 0 {
		return s.fixed
	}
	*buf = ts.AppendFormat((*buf)[:0], time.RFC3339Nano)
	return s.fixed + s.timestamps*(len(*buf)+len(`""`))
}

// locationBytes is the JSON size of loc under alias, replacing its null.
func (s bucketShape) locationBytes(buf *[]byte, alias string, loc vss.Location) int {
	shape, ok := s.locations[alias]
	if !ok {
		shape = fullLocationShape
	}
	latLen, lonLen := maxFloatJSONBytes, maxFloatJSONBytes
	if !shape.approximate {
		latLen, lonLen = floatJSONLen(buf, loc.Latitude), floatJSONLen(buf, loc.Longitude)
	}
	n := shape.fixed + shape.lat*latLen + shape.lon*lonLen
	if shape.hdop > 0 {
		n += shape.hdop * floatJSONLen(buf, loc.HDOP)
	}
	return n - nullJSONBytes
}

// signalBucketShape reads the bucket shape from the signals field's
// selection in ctx. Outside a GraphQL signals field (direct calls, tests) it
// assumes every requested alias, one timestamp and full locations.
func signalBucketShape(ctx context.Context, args *model.AggregatedSignalArgs) bucketShape {
	fc := graphql.GetFieldContext(ctx)
	if fc == nil || fc.Field.Field == nil || fc.Field.Definition == nil ||
		fc.Field.Definition.Type.Name() != "SignalAggregations" || !graphql.HasOperationContext(ctx) {
		return bucketShapeFromArgs(args)
	}
	opCtx := graphql.GetOperationContext(ctx)
	fields := graphql.CollectFieldsCtx(ctx, []string{"SignalAggregations"})
	s := bucketShape{fixed: objectJSONBytes + commaJSONBytes, locations: map[string]locationShape{}}
	for i, f := range fields {
		if i > 0 {
			s.fixed += commaJSONBytes
		}
		s.fixed += len(f.Alias) + keyJSONBytes
		switch f.Name {
		case timestampField:
			s.timestamps++
		case typenameField:
			s.fixed += signalAggregationsTypenameBytes
		default:
			s.cells++
			s.fixed += nullJSONBytes
			if len(f.Selections) > 0 {
				s.locations[f.Alias] = selectedLocationShape(opCtx, f)
			}
		}
	}
	return s
}

func selectedLocationShape(opCtx *graphql.OperationContext, f graphql.CollectedField) locationShape {
	shape := locationShape{fixed: objectJSONBytes, approximate: f.Name == model.ApproximateCoordinatesField}
	for i, sub := range graphql.CollectFields(opCtx, f.Selections, []string{"Location"}) {
		if i > 0 {
			shape.fixed += commaJSONBytes
		}
		shape.fixed += len(sub.Alias) + keyJSONBytes
		switch sub.Name {
		case latitudeField:
			shape.lat++
		case longitudeField:
			shape.lon++
		case hdopField:
			shape.hdop++
		case typenameField:
			shape.fixed += locationTypenameBytes
		}
	}
	return shape
}

func bucketShapeFromArgs(args *model.AggregatedSignalArgs) bucketShape {
	s := bucketShape{
		fixed:      objectJSONBytes + commaJSONBytes + len(timestampField) + keyJSONBytes,
		timestamps: 1,
		cells:      len(args.FloatArgs) + len(args.StringArgs) + len(args.LocationArgs),
	}
	field := func(alias string) int { return commaJSONBytes + len(alias) + keyJSONBytes + nullJSONBytes }
	for _, a := range args.FloatArgs {
		s.fixed += field(a.Alias)
	}
	for _, a := range args.StringArgs {
		s.fixed += field(a.Alias)
	}
	for _, a := range args.LocationArgs {
		s.fixed += field(a.Alias)
	}
	return s
}

// responseMeter totals the estimated JSON of one signals response against
// the cap, drawing from the operation's budget when ctx carries one so that
// aliased signals roots share the cap.
type responseMeter struct {
	limit   int
	budget  *opbudget.Budget
	bytes   int
	charged int
}

func newResponseMeter(ctx context.Context, limit int) *responseMeter {
	return &responseMeter{limit: limit, budget: opbudget.From(ctx)}
}

func (m *responseMeter) add(n int) { m.bytes += n }

// over reports whether the response, or the operation, has passed the cap.
func (m *responseMeter) over() bool {
	total := int64(m.bytes)
	if m.budget != nil {
		total = m.budget.AddBytes(int64(m.bytes - m.charged))
		m.charged = m.bytes
	}
	return total > int64(m.limit)
}

// cellMeter totals the cells (buckets × selected signal fields, nulls
// included) of one signals response against the data point cap, drawing
// from the operation's budget when ctx carries one so that aliased signals
// roots share the cap. The size cap does not bound memory on its own: a null
// field under a short alias is about 10 bytes of JSON but about 1.5 KB of
// gqlgen heap.
type cellMeter struct {
	limit  int
	budget *opbudget.Budget
	cells  int64
}

func newCellMeter(ctx context.Context, limit int) *cellMeter {
	return &cellMeter{limit: limit, budget: opbudget.From(ctx)}
}

// addOver adds n cells and reports whether the response, or the operation,
// has passed the cap.
func (m *cellMeter) addOver(n int) bool {
	total := m.cells + int64(n)
	m.cells = total
	if m.budget != nil {
		total = m.budget.AddCells(int64(n))
	}
	return total > int64(m.limit)
}

// eventFieldCount is how many fields an Event has. Outside a GraphQL events
// field (direct calls, tests) every one counts as selected.
const eventFieldCount = 5

// selectedEventFields is how many response cells one event fills: the
// fields selected on the events field in ctx, __typename aside, at least one.
func selectedEventFields(ctx context.Context) int {
	fc := graphql.GetFieldContext(ctx)
	if fc == nil || fc.Field.Field == nil || fc.Field.Definition == nil ||
		fc.Field.Definition.Type.Name() != "Event" || !graphql.HasOperationContext(ctx) {
		return eventFieldCount
	}
	n := 0
	for _, f := range graphql.CollectFieldsCtx(ctx, []string{"Event"}) {
		if f.Name != typenameField {
			n++
		}
	}
	return max(n, 1)
}

func tooManyEventCells(limit int) error {
	return ValidationError(fmt.Sprintf("query returns more than %d cells (events × selected fields, counted with the signals cells of the same request): use a shorter range, a lower limit or fewer fields or aliases", limit))
}

// floatJSONLen is the length of v as gqlgen writes it (%g).
func floatJSONLen(buf *[]byte, v float64) int {
	*buf = strconv.AppendFloat((*buf)[:0], v, 'g', -1, 64)
	return len(*buf)
}

// stringJSONLen is the length of s as gqlgen's MarshalString writes it:
// quoted, with \t \r \n \\ \" as two bytes and other control characters as
// \u00XX. Other bytes, invalid UTF-8 included, are written as they are.
func stringJSONLen(s string) int {
	n := len(s) + len(`""`)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\t', c == '\r', c == '\n', c == '\\', c == '"':
			n++
		case c < 0x20:
			n += len(`\u00XX`) - 1
		}
	}
	return n
}

func signalResponseTooLarge(limit int) error {
	return ValidationError(fmt.Sprintf("query response would be over %g MB of JSON: %s", float64(limit)/1e6, duck.NarrowQueryHint))
}
