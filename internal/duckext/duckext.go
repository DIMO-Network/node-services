// Package duckext decides which DuckDB extensions a service has, and where they come
// from: its image, or a download on a developer's machine.
package duckext

import (
	"sort"
	"strings"
)

// builds are the extensions' builds that the tests of this repository ran with, as
// duckdb_extensions() names them. DuckDB's download server keeps one build of an
// extension for each DuckDB version and replaces it there, so INSTALL gets whatever it
// has that day, and on a machine that has one already nothing at all. An image with
// another build than these fails to build, and a program with another one doesn't
// start: a new build comes in here, in a change of its own that the tests ran with.
var builds = map[string]string{
	"aws":              "9ba41b09a0",
	"ducklake":         "08089b16dc",
	"httpfs":           "f71cfdb4bf",
	"postgres_scanner": "8b9d0bbe8d",
	"spatial":          "37bff11aea",
}

// Setup is the first of a service's statements. Left to itself DuckDB downloads an
// extension that a query needs, and loads one that happens to be on the machine. In
// a pod it can do neither, so there the first query that needs an extension nobody
// asked for would fail, and nowhere else. With both off it fails everywhere.
//
// dir is where the image keeps the extensions, or "" for DuckDB's own folder.
func Setup(dir string) []string {
	stmts := []string{"SET autoinstall_known_extensions = false", "SET autoload_known_extensions = false"}
	if dir != "" {
		stmts = append(stmts, "SET extension_directory = '"+strings.ReplaceAll(dir, "'", "''")+"'")
	}
	return stmts
}

// Load loads the extensions. Those of an image (dir) are all there are. Without one
// they are downloaded first where they are missing. The last statement fails when one
// that is loaded is another build than the tests ran with; it reads no file and asks
// nobody.
func Load(dir string, names ...string) []string {
	var stmts []string
	for _, name := range names {
		if dir == "" {
			stmts = append(stmts, "INSTALL "+name)
		}
		stmts = append(stmts, "LOAD "+name)
	}
	return append(stmts, check(builds))
}

// Install downloads the extensions into the folder that Setup named and loads them, as
// an image's build does: that they load says that they are for this platform, and the
// last statement fails for another build than the tests ran with.
func Install(names ...string) []string {
	var stmts []string
	for _, name := range names {
		stmts = append(stmts, "INSTALL "+name, "LOAD "+name)
	}
	return append(stmts, check(builds))
}

// check is a statement that fails when a loaded extension, other than those that are
// part of DuckDB itself, is not the build that want has for it.
func check(want map[string]string) string {
	var known []string
	for name, build := range want {
		known = append(known, "('"+name+"', '"+build+"')")
	}
	sort.Strings(known)
	return `SELECT CASE WHEN count(*) > 0 THEN error('DuckDB extensions of another build than this program was tested with (internal/duckext has the list): '
			|| string_agg(extension_name || ' ' || coalesce(nullif(extension_version, ''), 'without a version'), ', ' ORDER BY extension_name)) END
		FROM duckdb_extensions()
		WHERE loaded AND install_mode IS DISTINCT FROM 'STATICALLY_LINKED'
			AND (extension_name, extension_version) NOT IN (VALUES ` + strings.Join(known, ", ") + `)`
}
