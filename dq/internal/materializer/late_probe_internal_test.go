package materializer

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func probeOf(rows []SignalRow) dedupProbe {
	return steadyProbe(rows, func(r SignalRow) (time.Time, string, int32) { return r.Timestamp, r.Subject, r.SubjectBucket })
}

func lateRow(car int, at time.Time) SignalRow {
	subject := fmt.Sprintf("did:dimo:car%d", car)
	return SignalRow{Subject: subject, SubjectBucket: int32(duck.HashBucket(subject)), Name: "speed", Timestamp: at,
		CloudEventID: fmt.Sprintf("%d-%d", car, at.Unix()), Source: "s", Producer: "p"}
}

// One car whose events come days late must not make each batch read all cars' files
// since then.
func TestLateRowsDontOpenTheOthersFiles(t *testing.T) {
	ctx := context.Background()
	db := newInternalLake(t)
	_, err := NewDuckLakeMaterializer(ctx, db, zerolog.Nop())
	require.NoError(t, err)
	today := time.Now().UTC().Truncate(24 * time.Hour)
	rows := []SignalRow{lateRow(1, today.Add(time.Second)), lateRow(2, today.AddDate(0, 0, -15).Add(time.Hour))}
	for b := range 4 {
		seedSignalDays(t, db, (int(rows[1].SubjectBucket)+b)%duck.NumLatestBuckets, today.AddDate(0, 0, -20), 20)
	}
	tmp, err := writeTempParquet(t.TempDir(), writeSignalParquet, rows)
	require.NoError(t, err)
	probe := probeOf(rows)
	assert.LessOrEqual(t, maxFilesRead(t, db, antiJoinInsert("lake.signals", tmp, probe, false)), 16, "the late car's files alone")
	probe.late = nil
	assert.GreaterOrEqual(t, maxFilesRead(t, db, antiJoinInsert("lake.signals", tmp, probe, false)), 60, "the test would notice")
}

// Whatever part of a batch is late, what is stored is skipped and what isn't is stored.
func TestSteadyProbe_FindsEveryDuplicate(t *testing.T) {
	ctx := context.Background()
	db := newInternalLake(t)
	_, err := NewDuckLakeMaterializer(ctx, db, zerolog.Nop())
	require.NoError(t, err)
	today := time.Now().UTC().Truncate(24 * time.Hour)
	total := 0
	for i, late := range []int{0, 1, 5, maxLateSubjects, maxLateSubjects + 1} {
		var rows []SignalRow
		at := today.Add(time.Duration(i) * time.Second)
		for car := range 10 {
			rows = append(rows, lateRow(car, at))
		}
		for car := range late { // some of them have rows of today too
			rows = append(rows, lateRow(car, at.AddDate(0, 0, -1-car%20)), lateRow(car, today.Add(-time.Duration(i+1)*time.Microsecond)))
		}
		half, err := writeTempParquet(t.TempDir(), writeSignalParquet, rows[:len(rows)/2])
		require.NoError(t, err)
		all, err := writeTempParquet(t.TempDir(), writeSignalParquet, rows)
		require.NoError(t, err)
		for _, q := range []string{antiJoinInsert("lake.signals", half, probeOf(rows[:len(rows)/2]), false),
			antiJoinInsert("lake.signals", all, probeOf(rows), false), antiJoinInsert("lake.signals", all, probeOf(rows), false)} {
			_, err := db.ExecContext(ctx, q)
			require.NoError(t, err)
		}
		total += len(rows)
		var n int
		require.NoError(t, db.QueryRowContext(ctx, "SELECT count(*) FROM lake.signals").Scan(&n))
		assert.Equal(t, total, n, "%d late cars", late)
	}
}
