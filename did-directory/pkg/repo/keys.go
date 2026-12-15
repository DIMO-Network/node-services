package repo

import (
	"slices"
	"time"
)

// KeyPeriod is one #dimo_org key of an org and the time from which it signed
// the org's commits: the time the directory accepted the operation that
// published it. An empty Key is a period in which the org published none.
type KeyPeriod struct {
	Key  string    `json:"key"`
	From time.Time `json:"from"`
}

// KeySchedule is an org's #dimo_org keys in the order they were published.
// A commit verifies against the key in force at its committedAt (At), so rotating
// the key does not invalidate the commits the old one signed (spec 2026-12-02
// decision 42).
//
// committedAt is the signer's own word, so whoever holds a retired key can
// still sign a commit dated inside that key's period and have it verify. That
// is accepted: such a commit enters no host's store, so it reaches proofs and
// VerifyLog only, never /authorize; and a grant it forges covers only the eras
// the org itself controlled, never a later owner's. A checkpoint commit under
// the new key naming the old key's last commit would close it (spec §8,
// "Forgery").
type KeySchedule []KeyPeriod

// KeyGrace widens each period at both ends, so a commit made within KeyGrace
// of a rotation verifies against either key. committedAt comes from the
// host's clock and a period's start from the registry's, and a host switches
// keys only once the registry has accepted the rotation. It is the registry's
// did.MaxClockSkew.
const KeyGrace = 5 * time.Minute

// SingleKey is a schedule of one key, in force at any time: what a verifier
// holds when it takes a key from the host, or knows the org never rotated.
func SingleKey(key string) KeySchedule { return KeySchedule{{Key: key}} }

// At returns the keys a commit made at t may be signed with: the one in force
// at t, and within KeyGrace of a rotation the one on the other side of it. The
// first key published is in force from the beginning, since a host signs an
// org's commits from the moment the org registers on it, before the org
// publishes the host's key. A period that published no key contributes none.
// The order the periods are listed in does not matter.
func (s KeySchedule) At(t time.Time) []string {
	sorted := slices.Clone(s)
	slices.SortStableFunc(sorted, func(a, b KeyPeriod) int { return a.From.Compare(b.From) })
	var keys []string
	for i, p := range sorted {
		if p.Key == "" || slices.Contains(keys, p.Key) {
			continue
		}
		if i > 0 && t.Before(p.From.Add(-KeyGrace)) {
			continue
		}
		if i+1 < len(sorted) && !t.Before(sorted[i+1].From.Add(KeyGrace)) {
			continue
		}
		keys = append(keys, p.Key)
	}
	return keys
}
