package did

import (
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func priorEraMarker(id, typ, endpoint string) map[string]Service {
	return map[string]Service{id: {Type: typ, Endpoint: endpoint}}
}

func transferWith(services map[string]Service) Operation {
	return Operation{Type: OpTypeTransfer, Services: services, Prev: ptr("cid")}
}

func TestValidateTransferMarker(t *testing.T) {
	car := controlledGenesis(t)
	marker := func(endpoint string) map[string]Service {
		return priorEraMarker(control.PriorEraServiceID, control.PriorEraServiceType, endpoint)
	}

	for label, services := range map[string]map[string]Service{
		"no services": nil,
		"erasable":    marker(control.PriorEraErasable),
		"protected":   marker(control.PriorEraProtected),
	} {
		op := transferWith(services)
		assert.NoError(t, ValidateTransferMarker(&op, car), label)
	}
	plain := Operation{Type: OpTypeCreate, Services: map[string]Service{}, Prev: ptr("cid")}
	assert.NoError(t, ValidateTransferMarker(&plain, car), "an op with no marker is not its business")
	assert.NoError(t, ValidateTransferMarker(car, nil))

	bad := map[string]Operation{
		"endpoint Erasable":     transferWith(marker("Erasable")),
		"endpoint empty":        transferWith(marker("")),
		"endpoint padded":       transferWith(marker("erasable ")),
		"endpoint other":        transferWith(marker("hard")),
		"other type":            transferWith(priorEraMarker(control.PriorEraServiceID, "DimoPriorEra", control.PriorEraErasable)),
		"type under another id": transferWith(priorEraMarker("prior", control.PriorEraServiceType, control.PriorEraErasable)),
		"id with another type":  transferWith(priorEraMarker(control.PriorEraServiceID, "DimoApp", control.PriorEraErasable)),
		"beside another service": transferWith(map[string]Service{
			control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable},
			"x":                       {Type: "Other", Endpoint: "y"},
		}),
		"two markers": transferWith(map[string]Service{
			control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable},
			"y":                       {Type: control.PriorEraServiceType, Endpoint: control.PriorEraProtected},
		}),
		"on a genesis":           {Type: OpTypeCreate, Services: marker(control.PriorEraErasable)},
		"on a plc_operation":     {Type: OpTypeCreate, Services: marker(control.PriorEraProtected), Prev: ptr("cid")},
		"on a revoke_since":      {Type: OpTypeRevokeSince, Services: marker(control.PriorEraErasable), Prev: ptr("cid")},
		"on a tombstone":         tombstoneAt(time.Now().UTC(), marker(control.PriorEraErasable)),
		"on a dimo_move":         {Type: OpTypeMove, Services: marker(control.PriorEraErasable), Prev: ptr("cid")},
		"type on a revoke_since": {Type: OpTypeRevokeSince, Services: priorEraMarker("x", control.PriorEraServiceType, "protected"), Prev: ptr("cid")},
	}
	for label, op := range bad {
		t.Run(label, func(t *testing.T) {
			err := ValidateTransferMarker(&op, car)
			require.Error(t, err)
			assert.Contains(t, err.Error(), control.PriorEraServiceID)
		})
	}
}

func TestSameStateExceptCustody_IgnoresPriorEra(t *testing.T) {
	head := &Operation{
		Type: OpTypeTransfer, AlsoKnownAs: []string{}, ControlCommitment: ptr("a"),
		Services: priorEraMarker(control.PriorEraServiceID, control.PriorEraServiceType, control.PriorEraErasable),
	}
	rev := &Operation{Type: OpTypeRevokeSince, AlsoKnownAs: []string{}, ControlCommitment: ptr("b"), Services: map[string]Service{}}
	assert.True(t, sameStateExceptCustody(head, rev))
	assert.True(t, sameStateExceptCustody(rev, head))

	other := map[string]Service{"x": {Type: "Other", Endpoint: "y"}}
	for k, v := range head.Services {
		other[k] = v
	}
	head.Services = other
	assert.False(t, sameStateExceptCustody(head, rev), "another service still counts")
	assert.Equal(t, 2, len(head.Services), "inputs are not mutated")
}
