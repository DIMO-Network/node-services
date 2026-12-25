package triggerstate

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestKey(t *testing.T) {
	did := "did:dimo:veh42"
	got := Key("abc-123-uuid", did)
	// triggerID kept as-is, DID's colons replaced.
	want := "abc-123-uuid.did_dimo_veh42"
	if got != want {
		t.Fatalf("Key = %q, want %q", got, want)
	}
}

func TestSanitize(t *testing.T) {
	cases := map[string]string{
		"plain":          "plain",
		"with:colons":    "with_colons",
		"spaces here":    "spaces_here",
		"wild*card":      "wild_card",
		"angle>brackets": "angle_brackets",
	}
	for in, want := range cases {
		if got := sanitize(in); got != want {
			t.Errorf("sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}

// What was sent to one owner is another's under no name, however alike the two are
// written, and every key begins with its vehicle.
func TestSignalMetric(t *testing.T) {
	t.Parallel()
	const car, metric = "did:dimo:car", "vss.speed"
	seen := map[string]string{MetricKey(car, metric): "the record of an older version", MetricKey(car, EventMetric("e.vss.speed")): "an event"}
	for _, owner := range []string{"", "did:dimo:a:b", "did:dimo:a_b", "did:dimo:a.b", "did:web:x.vss.speed", "did:key:z*>", "did:dimo:A:B"} {
		key := MetricKey(car, SignalMetric(owner, metric))
		require.Regexp(t, `^did_dimo_car\.owner\.[0-9a-f]{32}\.vss\.speed$`, key)
		require.Empty(t, seen[key], owner)
		seen[key] = "of " + owner
	}
}
