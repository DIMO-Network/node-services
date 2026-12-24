package decodestream

import "testing"

// publishGroup must return a marshal error rather than panicking when the
// payload can't be encoded. The old mustJSON panicked, and publishGroup runs
// (via handle) in the per-partition fetch goroutine with no recover — a single
// unmarshalable payload would take down the whole bridge (SR-19).
func TestPublishGroup_MarshalErrorReturns(t *testing.T) {
	b := &Bridge{}
	if _, err := publishGroup(b, "signal.x", []int{1}, "key", "x", func([]int) any { return make(chan int) }); err == nil {
		t.Fatal("expected a marshal error, got nil")
	}
}
