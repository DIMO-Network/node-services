package duck

import "testing"

// TestWithCatalogConnectTimeout pins the options added to a Postgres catalog
// DSN: connect_timeout, so a boot against an unreachable catalog fails in
// seconds, and libpq TCP keepalives. On a blackholed catalog (TCP open,
// nothing answering) DuckDB ignores its ctx and a catalog read blocks for
// minutes; keepalives turn the dead peer into an error in about a minute
// (30s idle + 3 x 10s probes). Options the DSN already sets are kept; only
// missing ones are added.
func TestWithCatalogConnectTimeout(t *testing.T) {
	const ka = "keepalives=1 keepalives_idle=30 keepalives_interval=10 keepalives_count=3"
	const kaURL = "keepalives=1&keepalives_idle=30&keepalives_interval=10&keepalives_count=3"
	cases := []struct {
		name, in, want string
	}{
		{"url", "postgres://u:p@h:5432/db", "postgres://u:p@h:5432/db?connect_timeout=10&" + kaURL},
		{"url with params", "postgres://h/db?sslmode=require", "postgres://h/db?sslmode=require&connect_timeout=10&" + kaURL},
		{"postgresql scheme", "postgresql://h/db", "postgresql://h/db?connect_timeout=10&" + kaURL},
		{"keyword", "host=h dbname=db", "host=h dbname=db connect_timeout=10 " + ka},
		{"url keeps connect_timeout", "postgres://h/db?connect_timeout=3", "postgres://h/db?connect_timeout=3&" + kaURL},
		{"keyword keeps connect_timeout", "host=h dbname=db connect_timeout=3", "host=h dbname=db connect_timeout=3 " + ka},
		{
			"url keeps its own keepalives_idle",
			"postgres://h/db?keepalives_idle=5",
			"postgres://h/db?keepalives_idle=5&connect_timeout=10&keepalives=1&keepalives_interval=10&keepalives_count=3",
		},
		{
			"keyword keeps keepalives=0 and its count",
			"host=h keepalives=0 dbname=db keepalives_count=9",
			"host=h keepalives=0 dbname=db keepalives_count=9 connect_timeout=10 keepalives_idle=30 keepalives_interval=10",
		},
		{
			"all set: unchanged",
			"host=h connect_timeout=3 keepalives=1 keepalives_idle=1 keepalives_interval=2 keepalives_count=4",
			"host=h connect_timeout=3 keepalives=1 keepalives_idle=1 keepalives_interval=2 keepalives_count=4",
		},
		{"file catalog untouched", "/var/lib/dq/catalog.db", "/var/lib/dq/catalog.db"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := withCatalogConnectTimeout(c.in); got != c.want {
				t.Errorf("withCatalogConnectTimeout(%q)\n got: %q\nwant: %q", c.in, got, c.want)
			}
		})
	}
}
