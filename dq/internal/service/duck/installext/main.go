// Command installext pre-installs DuckDB extensions into a directory so they
// can be baked into the container image (the distroless runtime has no
// network access or writable home for on-demand installs).
//
// Usage: go run ./internal/service/duck/installext -dir /duckdb/extensions
package main

import (
	"database/sql"
	"flag"
	"log"
	"strings"

	"github.com/DIMO-Network/node-services/internal/duckext"
	_ "github.com/duckdb/duckdb-go/v2"
)

func main() {
	dir := flag.String("dir", "", "directory to install extensions into (extension_directory)")
	extensions := flag.String("extensions", "httpfs,aws,spatial,ducklake,postgres", "comma-separated list of extensions to install")
	flag.Parse()

	if *dir == "" {
		log.Fatal("-dir is required")
	}

	db, err := sql.Open("duckdb", "")
	if err != nil {
		log.Fatalf("failed to open duckdb: %v", err)
	}
	defer db.Close() //nolint:errcheck

	for _, q := range duckext.Setup(*dir) {
		if _, err := db.Exec(q); err != nil {
			log.Fatalf("%s: %v", q, err)
		}
	}

	var names []string
	for ext := range strings.SplitSeq(*extensions, ",") {
		if ext = strings.TrimSpace(ext); ext != "" {
			names = append(names, ext)
		}
	}
	// LOAD verifies that a downloaded extension is usable on this platform, and the last
	// statement that each is the build the tests ran with.
	for _, q := range duckext.Install(names...) {
		if _, err := db.Exec(q); err != nil {
			log.Fatalf("%s: %v", q, err)
		}
	}
	log.Printf("installed %s into %s", strings.Join(names, ", "), *dir)
}
