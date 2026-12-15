package did

import (
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// priorEra is a transfer's prior-era marker with the given endpoint.
func priorEra(endpoint string) map[string]Service {
	return map[string]Service{control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: endpoint}}
}

// A hard delete walks back from the final era while the era was opened by a
// revoke_since (the same controller) or by a transfer whose seller consented
// (the erasable prior-era marker), and HardDeletedFrom is the start of the
// era it stops at: nil when that is the genesis era, the whole history. A
// transfer with no marker, the protected marker or a malformed one stops the
// walk; a soft tombstone deletes nothing.
func TestResolveControlState_HardDeleteWalk(t *testing.T) {
	genesis := controlledGenesis(t)
	first := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	deletedAt := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	// A step is one operation after the genesis, at its own time.
	type step func(at time.Time) Operation
	transfer := func(services map[string]Service) step {
		return func(at time.Time) Operation {
			return Operation{
				Type: OpTypeTransfer, Services: services,
				ControlCommitment: ptr(testCommitment(t, "did:dimo:buyer", 1)),
				EffectiveAt:       ptr(at.Format(time.RFC3339)), Prev: ptr("cid"),
			}
		}
	}
	revokeSince := func(at time.Time) Operation {
		return Operation{
			Type: OpTypeRevokeSince, Services: map[string]Service{},
			ControlCommitment: ptr(testCommitment(t, "did:dimo:owner", 1)),
			RevokeSince:       ptr(at.Add(-24 * time.Hour).Format(time.RFC3339)),
			EffectiveAt:       ptr(at.Format(time.RFC3339)), Prev: ptr("cid"),
		}
	}
	// A move re-commits the current era to another controller: it opens no
	// era and changes no era's opening, so it neither joins the walk nor
	// stops it.
	move := func(at time.Time) Operation {
		return Operation{
			Type: OpTypeMove, Services: map[string]Service{},
			ControlCommitment: ptr(testCommitment(t, "did:dimo:second-account", 1)),
			EffectiveAt:       ptr(at.Format(time.RFC3339)), Prev: ptr("cid"),
		}
	}
	// A row resolution skips (no commitment) opens no era, so it neither
	// joins the walk nor stops it.
	skippedErasable := func(at time.Time) Operation {
		op := transfer(priorEra(control.PriorEraErasable))(at)
		op.ControlCommitment = nil
		return op
	}
	marker := func(id, typ, endpoint string) map[string]Service {
		return map[string]Service{id: {Type: typ, Endpoint: endpoint}}
	}

	protected := transfer(priorEra(control.PriorEraProtected))
	unmarked := transfer(map[string]Service{})
	erasable := transfer(priorEra(control.PriorEraErasable))
	hard := deleteMarker(control.DeleteModeHard)

	cases := []struct {
		name  string
		steps []step
		tomb  map[string]Service
		// from is the era whose start is HardDeletedFrom; 0 is the genesis
		// era, whose start is nil: the whole history. -1 is not hard deleted.
		from int
	}{
		{"genesis-hard", nil, hard, 0},
		{"genesis-transfer(protected)-hard", []step{protected}, hard, 1},
		{"genesis-transfer(no marker)-hard", []step{unmarked}, hard, 1},
		{"genesis-transfer(nil services)-hard", []step{transfer(nil)}, hard, 1},
		{"genesis-transfer(erasable)-hard", []step{erasable}, hard, 0},
		{"genesis-transfer(protected)-transfer(erasable)-hard", []step{protected, erasable}, hard, 1},
		{"genesis-transfer(erasable)-transfer(protected)-hard", []step{erasable, protected}, hard, 2},
		{"genesis-transfer(erasable)-transfer(erasable)-hard", []step{erasable, erasable}, hard, 0},
		{"genesis-revokeSince-hard", []step{revokeSince}, hard, 0},
		{"genesis-transfer(protected)-revokeSince-hard", []step{protected, revokeSince}, hard, 1},
		{"genesis-revokeSince-transfer(protected)-hard", []step{revokeSince, protected}, hard, 2},
		{"genesis-transfer(erasable)-revokeSince-transfer(erasable)-hard", []step{erasable, revokeSince, erasable}, hard, 0},
		{"genesis-transfer(protected)-revokeSince-transfer(erasable)-revokeSince-hard", []step{protected, revokeSince, erasable, revokeSince}, hard, 1},
		{"a skipped row opens no era", []step{skippedErasable, protected}, hard, 1},

		// A move changes nothing the walk reads.
		{"genesis-move-hard", []step{move}, hard, 0},
		{"genesis-transfer(erasable)-move-hard", []step{erasable, move}, hard, 0},
		{"genesis-transfer(protected)-move-hard", []step{protected, move}, hard, 1},
		{"genesis-move-transfer(protected)-hard", []step{move, protected}, hard, 1},
		{"genesis-move-transfer(erasable)-hard", []step{move, erasable}, hard, 0},
		{"genesis-revokeSince-move-hard", []step{revokeSince, move}, hard, 0},
		{"genesis-transfer(protected)-move-transfer(erasable)-move-hard", []step{protected, move, erasable, move}, hard, 1},

		// A malformed marker is a protected transfer.
		{"marker of another type", []step{transfer(marker(control.PriorEraServiceID, "DimoPriorEra", control.PriorEraErasable))}, hard, 1},
		{"marker type in lower case", []step{transfer(marker(control.PriorEraServiceID, "dimoprioreramode", control.PriorEraErasable))}, hard, 1},
		{"marker beside another service", []step{transfer(map[string]Service{
			control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable},
			"dimo_org_host":           {Type: "DimoOrgHost", Endpoint: "https://h.example"},
		})}, hard, 1},
		{"marker type under another id", []step{transfer(marker("dimo_prior_era_1", control.PriorEraServiceType, control.PriorEraErasable))}, hard, 1},
		{"endpoint Erasable", []step{transfer(marker(control.PriorEraServiceID, control.PriorEraServiceType, "Erasable"))}, hard, 1},
		{"endpoint ERASABLE", []step{transfer(marker(control.PriorEraServiceID, control.PriorEraServiceType, "ERASABLE"))}, hard, 1},
		{"endpoint with a trailing space", []step{transfer(marker(control.PriorEraServiceID, control.PriorEraServiceType, "erasable "))}, hard, 1},

		// Without the hard marker nothing is deleted, consent or not.
		{"genesis-transfer(erasable)-soft", []step{erasable}, deleteMarker(control.DeleteModeSoft), -1},
		{"genesis-transfer(erasable)-plain tombstone", []step{erasable}, map[string]Service{}, -1},
		{"genesis-revokeSince-soft", []step{revokeSince}, deleteMarker(control.DeleteModeSoft), -1},
		{"genesis-transfer(erasable)-move-soft", []step{erasable, move}, deleteMarker(control.DeleteModeSoft), -1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ops := []Operation{*genesis}
			for i, s := range c.steps {
				ops = append(ops, s(first.AddDate(0, i, 0)))
			}
			ops = append(ops, tombstoneAt(deletedAt, c.tomb))

			st := ResolveControlState("did:dimo:car", ops)
			require.True(t, st.Deactivated)
			if c.from < 0 {
				assert.False(t, st.HardDeleted)
				assert.Nil(t, st.HardDeletedFrom)
				for n := range st.Eras {
					assert.False(t, st.EraHardDeleted(uint64(n)), "era %d", n)
				}
				return
			}
			assert.True(t, st.HardDeleted)
			require.Greater(t, len(st.Eras), c.from)
			if c.from == 0 {
				assert.Nil(t, st.HardDeletedFrom, "the walk reached the genesis era: the whole history")
			} else {
				require.NotNil(t, st.HardDeletedFrom)
				assert.Equal(t, *st.Eras[c.from].Start, *st.HardDeletedFrom, fmt.Sprintf("eraStart(%d)", c.from))
			}
			for n := range st.Eras {
				assert.Equal(t, n >= c.from, st.EraHardDeleted(uint64(n)), "era %d", n)
			}
		})
	}
}
