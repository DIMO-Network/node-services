package duckdbsize

import "testing"

func TestValidate(t *testing.T) {
	for _, ok := range []string{"", "18GiB", "4500MiB", "4608MiB", "1.5 GB", "10gib", "512KB", "100B", "2TiB"} {
		if err := Validate("X", ok); err != nil {
			t.Errorf("Validate(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"18", "GiB", "-1GiB", "18GiB'; DROP TABLE x;--", "18 GiBs", "90%", "1e3GB", " ", "18GiB\n", "0x10GB"} {
		if err := Validate("X", bad); err == nil {
			t.Errorf("Validate(%q) = nil, want error", bad)
		}
	}
}
