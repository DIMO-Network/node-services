// Package duckext decides which DuckDB extensions a service has, and where they come
// from: its image, or a download on a developer's machine.
package duckext

import "strings"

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
// they are downloaded first where they are missing.
func Load(dir string, names ...string) []string {
	var stmts []string
	for _, name := range names {
		if dir == "" {
			stmts = append(stmts, "INSTALL "+name)
		}
		stmts = append(stmts, "LOAD "+name)
	}
	return stmts
}
