package tests

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/materializer"
	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// publishHook is a LatestPublisher that keeps the newest reading of each car, as the
// real one does, and calls before ahead of each publish.
type publishHook struct {
	before func()
	speed  map[string]time.Time
}

func (p *publishHook) PublishLatest(_ context.Context, rows []materializer.SignalRow) {
	p.before()
	for _, r := range rows {
		if r.Timestamp.After(p.speed[r.Subject]) {
			p.speed[r.Subject] = r.Timestamp
		}
	}
}
func (p *publishHook) BatchSettled()                              {}
func (p *publishHook) EraseSubject(context.Context, string) error { return nil }

// once calls fn the first time that a backfill gets to stage.
func once(stage string, fn func()) func(string) {
	done := false
	return func(at string) {
		if at == stage && !done {
			done = true
			fn()
		}
	}
}

// backfillWorld is a lake with four cars in one day. gone is erased with its whole
// history, sold from noon on. again is the car that was gone, connected anew, which
// gives it another DID. other has nothing to do with it.
type backfillWorld struct {
	t                        *testing.T
	ctx                      context.Context
	live, beside             *duck.Service // the materializer's, and the backfill's
	mat                      *materializer.DuckLakeMaterializer
	runner                   *materializer.Runner
	gone, sold, again, other string
	day, noon                time.Time
}

func newBackfillWorld(t *testing.T, live, beside *duck.Service, decoded bool) *backfillWorld {
	did := func(n int) string { return fmt.Sprintf("did:erc721:137:%s:%d", vehicleNFT.Hex(), n) }
	day := time.Now().UTC().AddDate(0, 0, -3).Truncate(24 * time.Hour)
	w := &backfillWorld{t: t, ctx: context.Background(), live: live, beside: beside,
		gone: did(71), sold: did(72), again: did(73), other: did(74), day: day, noon: day.Add(12 * time.Hour)}
	for _, car := range []string{w.gone, w.sold, w.again, w.other} {
		for _, h := range []int{10, 14} {
			at := day.Add(time.Duration(h) * time.Hour)
			if car == w.again {
				at = at.Add(8 * time.Hour)
			}
			seedRawStatus(t, live.DB(), fmt.Sprintf("s-%s-%d", car, h), car, at, speedAt(at, float64(h)))
			seedRawEvent(t, live, deviceEvents(fmt.Sprintf("e-%s-%d", car, h), car, at, eventAt(evEngineBlock, at)))
		}
	}
	w.mat, w.runner = newRunner(t, live.DB())
	if !decoded { // the range the materializer skipped, which a backfill is for
		_, err := live.DB().ExecContext(w.ctx, `UPDATE lake.ingest_progress SET cursor = (SELECT max(snapshot_id)::VARCHAR FROM ducklake_snapshots('lake'))
			WHERE partition = 'lake.raw_events#snapshot'`)
		require.NoError(t, err)
	}
	drainRunner(t, w.ctx, w.runner)
	refreshRollup(t, w.ctx, w.mat, day.AddDate(0, 0, 1))
	s, e := decodedCounts(t, live.DB(), w.gone, time.Time{})
	require.Equal(t, decoded, s+e > 0)
	return w
}

// listAndDeleteRaw is din's part of the erasure.
func (w *backfillWorld) listAndDeleteRaw() {
	for car, from := range map[string]*time.Time{w.gone: nil, w.sold: &w.noon} {
		dinDeleteRaw(w.t, w.live.DB(), car, from)
		markErased(w.t, w.live.DB(), car, from, true)
	}
}

func (w *backfillWorld) erase() {
	w.t.Helper()
	w.listAndDeleteRaw()
	n, err := w.mat.EraseDue(w.ctx)
	require.NoError(w.t, err)
	require.Equal(w.t, 2, n)
}

// backfiller is what `dq -backfill-from -backfill-to` runs, beside the materializer.
func (w *backfillWorld) backfiller() (*materializer.DuckLakeMaterializer, *materializer.Runner) {
	mat, runner := newRunner(w.t, w.beside.DB())
	return mat.WithDailyRollup(materializer.DailyRollupOn, 0), runner
}

func (w *backfillWorld) backfill(mat *materializer.DuckLakeMaterializer, runner *materializer.Runner) {
	w.t.Helper()
	_, err := mat.BackfillTimeRange(w.ctx, runner, w.day, w.day.AddDate(0, 0, 1))
	require.NoError(w.t, err)
}

func (w *backfillWorld) flush(mat *materializer.DuckLakeMaterializer, runner *materializer.Runner) error {
	require.NoError(w.t, mat.PersistDailyLateSubjects(w.ctx))
	require.NoError(w.t, runner.FlushRollup(w.ctx))
	return runner.FlushEventRollup(w.ctx)
}

// check lets the materializer go on by itself, and then nothing may be left of what was
// erased, and everything of the rest must be there.
func (w *backfillWorld) check() {
	w.t.Helper()
	db := w.live.DB()
	for i := range 3 {
		drainRunner(w.t, w.ctx, w.runner)
		_, err := w.mat.EraseDue(w.ctx)
		require.NoError(w.t, err)
		refreshRollup(w.t, w.ctx, w.mat, w.day.AddDate(0, 0, 2+i))
		require.NoError(w.t, w.mat.RecomputeRawTypesRollup(w.ctx))
	}
	for car, want := range map[string]int64{w.gone: 0, w.sold: 1, w.again: 2, w.other: 2} {
		s, e := decodedCounts(w.t, db, car, time.Time{})
		assert.EqualValues(w.t, want, s, "signals of %s", car)
		assert.EqualValues(w.t, want, e, "events of %s", car)
		assert.Equal(w.t, want, subjectRollup(w.t, w.ctx, db, car)[car+"|speed"].count, "signals_latest of %s", car)
		_, n, _, _ := eventsLatestRow(w.t, db, car, evEngineBlock)
		assert.Equal(w.t, want, n, "events_latest of %s", car)
		assert.Equal(w.t, want, rawTypesCount(w.t, db, car, "dimo.status"), "raw_types_latest of %s", car)
	}
	s, e := decodedCounts(w.t, db, w.sold, w.noon)
	assert.Zero(w.t, s+e, "of the erased era")
	for _, car := range []string{w.gone, w.sold} {
		done, _, _ := dqErasure(w.t, db, car)
		assert.True(w.t, done)
	}
}

// A backfill runs beside the materializer, in a process of its own, and can take longer
// than an erasure does from end to end. Whenever that happens meanwhile, an erased car's
// rows must not come back, and the other cars' rows must arrive.
func TestBackfill_CarErasedMeanwhile(t *testing.T) {
	stages := map[string]func(w *backfillWorld){
		// Raw rows can still come in late, after din is through.
		"before it starts": func(w *backfillWorld) {
			w.erase()
			at := w.day.Add(15 * time.Hour)
			seedRawStatus(w.t, w.live.DB(), "late", w.gone, at, speedAt(at, 1))
			mat, runner := w.backfiller()
			w.backfill(mat, runner)
			dinDeleteRaw(w.t, w.live.DB(), w.gone, nil)
			require.NoError(w.t, w.flush(mat, runner))
		},
		"after it read": func(w *backfillWorld) {
			mat, runner := w.backfiller()
			mat.WithBackfillHook(once("decoded", w.erase))
			pub := &publishHook{before: func() {}, speed: map[string]time.Time{}}
			mat.WithLatestPublisher(pub)
			w.backfill(mat, runner)
			require.NoError(w.t, w.flush(mat, runner))
			assert.NotContains(w.t, pub.speed, w.gone)
			assert.Equal(w.t, w.day.Add(10*time.Hour), pub.speed[w.sold].UTC(), "the reading from before the erased era")
			assert.Equal(w.t, w.day.Add(14*time.Hour), pub.speed[w.other].UTC())
		},
		"after it looked at the list, before its transaction": func(w *backfillWorld) {
			mat, runner := w.backfiller()
			erased := false
			mat.WithLatestPublisher(&publishHook{speed: map[string]time.Time{}, before: func() {
				if !erased {
					erased = true
					w.erase()
				}
			}})
			w.backfill(mat, runner)
			require.NoError(w.t, w.flush(mat, runner))
		},
		"before it commits": func(w *backfillWorld) {
			mat, runner := w.backfiller()
			mat.WithBackfillHook(once("commit", w.erase))
			w.backfill(mat, runner)
			require.NoError(w.t, w.flush(mat, runner))
		},
		"after it read, by din only": func(w *backfillWorld) {
			mat, runner := w.backfiller()
			mat.WithBackfillHook(once("decoded", w.listAndDeleteRaw))
			w.backfill(mat, runner)
			require.NoError(w.t, w.flush(mat, runner))
		},
		"before it commits, and it is killed": func(w *backfillWorld) {
			mat, runner := w.backfiller()
			mat.WithBackfillHook(once("commit", func() {
				w.erase()
				panic("killed")
			}))
			require.Panics(w.t, func() { w.backfill(mat, runner) })
			again, runner := w.backfiller()
			w.backfill(again, runner)
			require.NoError(w.t, w.flush(again, runner))
		},
		"after it commits, and it is killed": func(w *backfillWorld) {
			mat, runner := w.backfiller()
			w.backfill(mat, runner)
			w.erase()
			w.mat, w.runner = newRunner(w.t, w.live.DB())
			w.mat.WithDailyRollup(materializer.DailyRollupOn, 0)
			// What the killed one had no time for: the summaries of the other cars.
			_, err := w.mat.MarkUnflushedEvents(w.ctx)
			require.NoError(w.t, err)
			again, runner := w.backfiller()
			w.backfill(again, runner)
			require.NoError(w.t, w.flush(again, runner))
		},
		"while it recomputes the summaries": func(w *backfillWorld) {
			mat, runner := w.backfiller()
			w.backfill(mat, runner)
			erased := false
			mat.WithEraseDeleteHook(func(string) bool {
				if !erased {
					erased = true
					w.erase()
				}
				return false
			})
			require.ErrorContains(w.t, w.flush(mat, runner), "conflict")
			require.True(w.t, erased)
			require.NoError(w.t, w.flush(mat, runner), "what is left to do is still marked")
		},
		"after it is through": func(w *backfillWorld) {
			mat, runner := w.backfiller()
			w.backfill(mat, runner)
			require.NoError(w.t, w.flush(mat, runner))
			w.erase()
		},
		// Here the erasure is the one that commits second.
		"and it commits while the erasure deletes": func(w *backfillWorld) {
			deleting, committed, erased := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			w.mat.WithEraseDeleteHook(func(string) bool {
				if deleting != nil {
					close(deleting)
					deleting = nil
					<-committed
				}
				return false
			})
			mat, runner := w.backfiller()
			begun := deleting
			mat.WithBackfillHook(once("commit", func() {
				w.listAndDeleteRaw()
				go func() {
					_, err := w.mat.EraseDue(w.ctx)
					erased <- err
				}()
				<-begun
			}))
			w.backfill(mat, runner)
			close(committed)
			require.ErrorContains(w.t, <-erased, "conflict")
			require.NoError(w.t, w.flush(mat, runner))
		},
	}
	for catalog, open := range backfillCatalogs {
		for stage, run := range stages {
			t.Run(catalog+"/"+stage, func(t *testing.T) {
				t.Parallel()
				live, beside := open(t)
				createErasures(t, live.DB())
				// The erasure's DELETE finds rows in the one and none in the other,
				// where DuckLake would see no conflict by itself.
				w := newBackfillWorld(t, live, beside, catalog == "postgres")
				run(w)
				w.check()
			})
		}
	}
}

// Without an eraser in din there is no list of erased cars.
func TestBackfill_NoErasureTable(t *testing.T) {
	for catalog, open := range backfillCatalogs {
		t.Run(catalog, func(t *testing.T) {
			live, beside := open(t)
			w := newBackfillWorld(t, live, beside, false)
			mat, runner := w.backfiller()
			w.backfill(mat, runner)
			require.NoError(t, w.flush(mat, runner))
			for _, car := range []string{w.gone, w.sold, w.again, w.other} {
				s, e := decodedCounts(t, live.DB(), car, time.Time{})
				assert.Equal(t, 2, s)
				assert.Equal(t, 2, e)
			}
		})
	}
}

// backfillCatalogs open a lake for the materializer and for a backfill beside it.
var backfillCatalogs = map[string]func(t *testing.T) (live, beside *duck.Service){
	"file": func(t *testing.T) (*duck.Service, *duck.Service) {
		svc := newLakeService(t, t.TempDir())
		return svc, svc
	},
	"postgres": func(t *testing.T) (*duck.Service, *duck.Service) {
		dsn, data := pgtest.URL(t), t.TempDir()
		live := newPGLakeService(t, dsn, data)
		createRawEvents(t, live.DB())
		return live, newPGLakeService(t, dsn, data)
	},
}
