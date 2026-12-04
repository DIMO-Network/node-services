package repo

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The keys a commit may be signed with are the one in force at its time and,
// within KeyGrace of a rotation, the one on the other side of it. The first
// key published is in force from the beginning; after a key is withdrawn
// there is none.
func TestKeyScheduleAt(t *testing.T) {
	rotation := logStart.Add(time.Hour)
	s := KeySchedule{{Key: "did:key:old", From: logStart}, {Key: "did:key:new", From: rotation}}

	for at, want := range map[time.Time][]string{
		logStart.Add(-30 * 24 * time.Hour):    {"did:key:old"}, // signed before the org published it
		logStart:                              {"did:key:old"},
		rotation.Add(-KeyGrace - time.Second): {"did:key:old"},
		rotation.Add(-time.Second):            {"did:key:old", "did:key:new"},
		rotation.Add(KeyGrace - time.Second):  {"did:key:old", "did:key:new"},
		rotation.Add(KeyGrace):                {"did:key:new"},
		rotation.Add(365 * 24 * time.Hour):    {"did:key:new"},
	} {
		assert.ElementsMatch(t, want, s.At(at), at)
	}

	withdrawn := append(s, KeyPeriod{From: rotation.Add(time.Hour)})
	assert.Empty(t, withdrawn.At(rotation.Add(2*time.Hour)), "a document that stops publishing #dimo_org leaves no key in force")

	assert.Equal(t, []string{"did:key:only"}, SingleKey("did:key:only").At(time.Time{}), "one key, in force at any time")

	unsorted := KeySchedule{s[1], s[0]}
	assert.Equal(t, []string{"did:key:old"}, unsorted.At(logStart.Add(time.Minute)), "the order periods are listed in does not matter")
}

// A log that spans a rotation of #dimo_org verifies when each commit is checked
// against the key in force at its committedAt (spec 2026-12-02 decision 42).
func TestVerifyLogAcrossRotation(t *testing.T) {
	const did = "did:dimo:org"
	old, rotated := newKey(t), newKey(t)
	// Commits are made at 12:00 through 12:04, and the org rotated at 12:02:30:
	// the first three are the old key's and the last two the new key's.
	schedule := KeySchedule{
		{Key: didKeyOf(t, old), From: logStart.Add(-time.Hour)},
		{Key: didKeyOf(t, rotated), From: logStart.Add(150 * time.Second)},
	}
	log := signedLogKeys(t, did, old, old, old, rotated, rotated)

	_, err := VerifyLog(did, log, schedule)
	require.NoError(t, err)

	// Against today's key alone, the commits before the rotation fail. That is
	// what every verifier anchored on the directory saw before key schedules.
	_, err = VerifyLog(did, log, SingleKey(didKeyOf(t, rotated)))
	assert.ErrorContains(t, err, "seq 1:")

	// The host may go on signing with the old key for a little while after
	// the registry accepted the rotation: its clock is not the registry's, and
	// it switches keys once the rotation is accepted.
	straddle := signedLogKeys(t, did, old, old, old, old, rotated)
	_, err = VerifyLog(did, straddle, schedule)
	require.NoError(t, err)

	// Past KeyGrace, the old key signs nothing that verifies.
	early := KeySchedule{schedule[0], {Key: didKeyOf(t, rotated), From: logStart.Add(-KeyGrace - time.Minute)}}
	_, err = VerifyLog(did, log, early)
	assert.ErrorContains(t, err, "seq 1:")

	// A host signs from the moment the org registers on it, before the org
	// publishes the key: the first key published covers those commits.
	late := KeySchedule{{Key: didKeyOf(t, old), From: logStart.Add(time.Hour)}}
	_, err = VerifyLog(did, signedLog(t, old, did), late)
	require.NoError(t, err)

	// A commit made where no key is in force has none to verify against.
	withdrawn := KeySchedule{{Key: didKeyOf(t, old)}, {From: logStart.Add(-time.Hour)}}
	_, err = VerifyLog(did, signedLog(t, old, did), withdrawn)
	assert.ErrorContains(t, err, "seq 1: no #dimo_org key in force")
}
