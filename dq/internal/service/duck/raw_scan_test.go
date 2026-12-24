package duck

import "testing"

// malformedExtrasRow scans a raw_events row whose extras JSON carries a non-string
// tag, which cloudevent.RestoreNonColumnFields once panicked on. Only the extras
// column (the 9th Scan dest) is populated; the rest stay zero.
type malformedExtrasRow struct{}

func (malformedExtrasRow) Scan(dest ...any) error {
	if p, ok := dest[8].(**string); ok {
		s := `{"tags":[42]}`
		*p = &s
	}
	return nil
}

// scanStoredEvent must not panic on a poisoned raw_events row: the fetch gRPC path has
// no recover middleware, so a panic would crash the server.
func TestScanStoredEvent_MalformedExtrasDoesNotPanic(t *testing.T) {
	if _, err := scanStoredEvent(malformedExtrasRow{}); err != nil {
		t.Fatalf("scanStoredEvent returned error on malformed extras: %v", err)
	}
}
