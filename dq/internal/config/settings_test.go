package config

import "testing"

func TestSignalDataPointLimit(t *testing.T) {
	for _, v := range []int{0, -1} {
		if got := (Settings{MaxSignalDataPoints: v}).SignalDataPointLimit(); got != 300_000 {
			t.Fatalf("MAX_SIGNAL_DATA_POINTS=%d: got %d, want 300000", v, got)
		}
	}
	if got := (Settings{MaxSignalDataPoints: 42}).SignalDataPointLimit(); got != 42 {
		t.Fatalf("override: got %d, want 42", got)
	}
}

func TestSignalResponseByteLimit(t *testing.T) {
	for _, v := range []int{0, -1} {
		if got := (Settings{MaxSignalResponseBytes: v}).SignalResponseByteLimit(); got != 10_000_000 {
			t.Fatalf("MAX_SIGNAL_RESPONSE_BYTES=%d: got %d, want 10000000", v, got)
		}
	}
	if got := (Settings{MaxSignalResponseBytes: 42}).SignalResponseByteLimit(); got != 42 {
		t.Fatalf("override: got %d, want 42", got)
	}
}

func TestOperationPayloadByteLimit(t *testing.T) {
	if got := (Settings{}).OperationPayloadByteLimit(); got != 67108864 {
		t.Fatalf("unset MAX_OPERATION_PAYLOAD_BYTES: got %d, want 67108864", got)
	}
	if got := (Settings{MaxOperationPayloadBytes: 42}).OperationPayloadByteLimit(); got != 42 {
		t.Fatalf("override: got %d, want 42", got)
	}
}
