package lake

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/DIMO-Network/node-services/internal/duckext"
	duckdb "github.com/duckdb/duckdb-go/v2"
)

// extensions are all that bootstrap may load.
var extensions = []string{"ducklake", "postgres", "httpfs", "aws"}

// InstallExtensions downloads the DuckDB extensions din needs into dir.
// Run at image build time so pods never fetch extensions over the
// network at startup; point DUCKDB_EXTENSION_DIR at the same dir.
func InstallExtensions(ctx context.Context, dir string) error {
	connector, err := duckdb.NewConnector("", nil)
	if err != nil {
		return fmt.Errorf("opening duckdb: %w", err)
	}
	db := sql.OpenDB(connector)
	defer db.Close() //nolint:errcheck

	stmts := duckext.Setup(dir)
	for _, name := range extensions {
		stmts = append(stmts, "INSTALL "+name, "LOAD "+name) // LOAD: it works on this platform
	}
	for _, q := range stmts {
		if _, err := db.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	return nil
}
