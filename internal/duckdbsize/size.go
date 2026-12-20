// Package duckdbsize validates DuckDB size strings (memory_limit,
// max_temp_directory_size) read from the environment, so a typo or an injected
// quote fails at startup instead of at the first spill.
package duckdbsize

import (
	"fmt"
	"regexp"
)

var sizeRE = regexp.MustCompile(`(?i)^[0-9]+(\.[0-9]+)?\s?(B|KB|MB|GB|TB|KiB|MiB|GiB|TiB)$`)

// Validate returns an error unless v is empty (DuckDB default) or a size DuckDB
// accepts, such as "18GiB" or "4500MiB". name is the env var for the message.
func Validate(name, v string) error {
	if v == "" || sizeRE.MatchString(v) {
		return nil
	}
	return fmt.Errorf("%s=%q is not a size such as 18GiB or 4500MiB", name, v)
}
