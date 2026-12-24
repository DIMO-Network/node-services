// Package pgdsn completes the DSN with which DuckDB attaches the lake's Postgres
// catalog, the same way for every service.
package pgdsn

import "strings"

// Is reports whether dsn is a Postgres connection string (URL or libpq keyword form)
// rather than a catalog file path.
func Is(dsn string) bool {
	return strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") ||
		strings.Contains(dsn, "host=") || strings.Contains(dsn, "dbname=")
}

// options are the libpq options that WithTimeouts adds when the DSN doesn't already
// set them, in this order.
//
//   - connect_timeout: a boot against an unreachable catalog fails in seconds
//     (pod restarts + retries) instead of blocking on the OS TCP timeout.
//   - keepalives*: TCP keepalives detect a dead peer or a dropped network
//     path on an idle connection (catalog host gone, failover to a new
//     address, a NAT or conntrack entry dropped) and turn it into an error in
//     about a minute (30s idle + 3 probes 10s apart) instead of the OS
//     default of hours. They do not help when the peer's TCP stack is alive
//     but Postgres doesn't answer (a paused or wedged PG still ACKs the
//     probes), nor while unacknowledged data is in flight (tcp_user_timeout
//     covers that). The postgres extension passes them through to libpq, in
//     URL and keyword form alike.
var options = []struct{ key, value string }{
	{"connect_timeout", "10"},
	{"keepalives", "1"},
	{"keepalives_idle", "30"},
	{"keepalives_interval", "10"},
	{"keepalives_count", "3"},
}

// hasOption reports whether a URL query or keyword DSN already sets key.
// The key must start the DSN or follow a separator, so "keepalives" doesn't
// match inside "keepalives_idle=".
func hasOption(dsn, key string) bool {
	for i := 0; ; {
		j := strings.Index(dsn[i:], key)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(key)
		before := start == 0 || strings.ContainsRune(" \t\n?&", rune(dsn[start-1]))
		after := strings.TrimLeft(dsn[end:], " \t")
		if before && strings.HasPrefix(after, "=") {
			return true
		}
		i = end
	}
}

// WithTimeouts adds options (connect_timeout and TCP keepalives) to a Postgres catalog
// DSN, keeping any of them the DSN already sets. No-op for a file catalog.
func WithTimeouts(dsn string) string {
	if !Is(dsn) {
		return dsn
	}
	isURL := strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://")
	var b strings.Builder
	b.WriteString(dsn)
	hasQuery := strings.ContainsRune(dsn, '?')
	for _, o := range options {
		if hasOption(dsn, o.key) {
			continue
		}
		switch {
		case !isURL:
			b.WriteByte(' ')
		case hasQuery:
			b.WriteByte('&')
		default:
			b.WriteByte('?')
			hasQuery = true
		}
		b.WriteString(o.key + "=" + o.value)
	}
	return b.String()
}
