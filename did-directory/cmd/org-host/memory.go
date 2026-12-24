package main

import (
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// limitMemory has Go collect harder as the container's limit comes near, which it
// doesn't know of by itself, instead of growing past it. GOMEMLIMIT says otherwise.
func limitMemory() int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	b, err := os.ReadFile("/sys/fs/cgroup/memory.max")
	if err != nil {
		return 0
	}
	limit, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil { // "max": there is none
		return 0
	}
	limit = limit / 10 * 9
	debug.SetMemoryLimit(limit)
	return limit
}
