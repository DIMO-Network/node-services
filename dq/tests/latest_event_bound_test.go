package tests

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/materializer"
	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/dq/pkg/grpc"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// The search for a car's newest event starts at the last one that raw_types_latest
// knows. Whatever came or went since the rollup was made, and whatever else is asked
// for, it must find what a search through everything finds.
func TestLatestEvent_AsWithoutTheBound(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewPCG(seed, 0))
	pick := func(of ...string) string { return of[r.IntN(len(of))] }
	ctx := context.Background()
	svc := newLakeService(t, t.TempDir())
	db := svc.DB()
	search := duck.NewLakeEventService(svc, nil, nil, "")
	mat, err := materializer.NewDuckLakeMaterializer(ctx, db, zerolog.Nop())
	require.NoError(t, err)
	base := time.Now().UTC().Truncate(24 * time.Hour)
	at := func() time.Time {
		return base.Add(-time.Duration(r.IntN(100)) * time.Hour).Add(time.Duration(r.IntN(3000)) * time.Millisecond)
	}
	car := func() string { return fmt.Sprintf("did:dimo:car%d", r.IntN(3)) }
	in := func(vs ...string) *grpc.StringFilterOption { return &grpc.StringFilterOption{In: vs} }
	found := 0
	for range 25 {
		if r.IntN(3) == 0 {
			require.NoError(t, mat.RecomputeRawTypesRollup(ctx))
		}
		for range 1 + r.IntN(4) {
			subject, id, source, ts := car(), fmt.Sprint(r.IntN(40)), pick("a", "b"), at()
			typ, voids := pick("dimo.status", "dimo.events"), ""
			if r.IntN(3) == 0 {
				typ, voids, id = "dimo.tombstone", id, "void-"+id
			}
			for range 1 + r.IntN(2) { // delivered twice in the same second
				_, err := db.ExecContext(ctx, `INSERT INTO lake.raw_events (subject, "time", type, id, source, producer, data_content_type, data_version, extras, voids_id)
					VALUES (?, ?, ?, ?, ?, ?, '', 'v1', '{}', ?)`,
					subject, ts, typ, id, source, "device:"+source, voids)
				require.NoError(t, err)
				ts = ts.Truncate(time.Second).Add(time.Duration(r.IntN(1000)) * time.Millisecond)
			}
		}
		if r.IntN(5) == 0 { // erased, or sold: the last events are gone
			from := at()
			dinDeleteRaw(t, db, car(), &from)
		}
		for range 6 {
			opts := &grpc.AdvancedSearchOptions{Subject: in(car())}
			if r.IntN(5) == 0 {
				opts.Subject = in(car(), car())
			}
			if r.IntN(2) == 0 {
				opts.Type = in(pick("dimo.status", "dimo.events", "dimo.tombstone"))
			} else if r.IntN(4) == 0 {
				opts.Type = &grpc.StringFilterOption{NotIn: []string{"dimo.status"}}
			}
			if r.IntN(3) == 0 {
				opts.Source = in(pick("a", "b"))
			}
			if r.IntN(3) == 0 {
				opts.Producer = in(pick("device:a", "device:b"))
			}
			if r.IntN(4) == 0 {
				opts.After = timestamppb.New(at())
			}
			if r.IntN(4) == 0 {
				opts.Before = timestamppb.New(at())
			}
			all, err := search.ListIndexesAdvanced(ctx, 1, opts) // has no bound
			require.NoError(t, err)
			got, err := search.GetLatestIndexAdvanced(ctx, opts)
			if len(all) == 0 {
				require.ErrorIs(t, err, duck.ErrNotFound, "%v", opts)
				continue
			}
			require.NoError(t, err, "%v", opts)
			require.Equal(t, all[0], got, "%v", opts)
			found++
		}
	}
	assert.Greater(t, found, 30, "too few questions with an answer")
}

// With the rollup the older days aren't opened at all, else a year of them would be.
func TestLatestEvent_OpensNoOlderFile(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	svc := newLakeService(t, dir)
	mat, err := materializer.NewDuckLakeMaterializer(ctx, svc.DB(), zerolog.Nop())
	require.NoError(t, err)
	files := func() []string {
		var out []string
		require.NoError(t, filepath.WalkDir(dir+"/lakedata/main/raw_events", func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				out = append(out, p)
			}
			return err
		}))
		return out
	}
	insert := func(day int) {
		_, err := svc.DB().ExecContext(ctx, `INSERT INTO lake.raw_events (subject, "time", type, id, source, producer, data_content_type, data_version, extras)
			SELECT 'did:dimo:car', TIMESTAMPTZ '2026-06-01 00:00:00Z' + to_days(?::INTEGER) + to_seconds(range), 'dimo.status', ? || '-' || range, 'a', 'b', '', 'v1', '{}' FROM range(100)`, day, fmt.Sprint(day))
		require.NoError(t, err)
	}
	insert(1)
	old := files()
	require.NotEmpty(t, old)
	insert(2)
	require.NoError(t, mat.RecomputeRawTypesRollup(ctx))
	for _, f := range old {
		require.NoError(t, os.Remove(f))
	}
	require.False(t, slices.Equal(old, files()))

	opts := &grpc.AdvancedSearchOptions{Subject: &grpc.StringFilterOption{In: []string{"did:dimo:car"}}}
	search := duck.NewLakeEventService(svc, nil, nil, "")
	got, err := search.GetLatestIndexAdvanced(ctx, opts)
	require.NoError(t, err)
	assert.Equal(t, "2-99", got.ID)
	_, err = search.ListIndexesAdvanced(ctx, 1, opts)
	require.Error(t, err, "the older file is gone, and a search through everything needs it")
}
