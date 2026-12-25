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
// network at startup; point DUCKDB_EXTENSION_DIR at the same dir. It fails
// for a build of one that the tests didn't run with (duckext).
func InstallExtensions(ctx context.Context, dir string) error {
	connector, err := duckdb.NewConnector("", nil)
	if err != nil {
		return fmt.Errorf("opening duckdb: %w", err)
	}
	db := sql.OpenDB(connector)
	defer db.Close() //nolint:errcheck

	for _, q := range append(duckext.Setup(dir), duckext.Install(extensions...)...) {
		if _, err := db.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	return nil
}
