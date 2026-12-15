package orghost

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A car's controller writes the car's documents, such as its details (the v2
// thing definition), and reads them back, through /authorize with no uri:
// documents:write is live and held in the controller's current era,
// documents:read is historical over every era it held. Nobody else holds
// either through the root, and no delegation carries documents:write, so no
// app can be granted it; apps keep reading under a grant with documents:read.
func TestControllerDocuments(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			base := newOrgDID()
			owner, stranger, buyer, app := base+"-owner", base+"-stranger", base+"-buyer", base+"-app"
			car := base + "-car"
			h.clock = day(1)
			for _, did := range []string{owner, stranger, buyer} {
				h.publish(did)
				status, body := h.do(http.MethodPost, "/orgs/"+did, did, nil)
				require.Equal(t, http.StatusCreated, status, body)
			}
			status, body := h.do(http.MethodPut, "/parties/"+owner, dimoDID, map[string]any{"kind": "person"})
			require.Equal(t, http.StatusOK, status, body)
			h.control(car, owner)

			// The owner writes and reads its own car's documents.
			status, body = h.authorize(day(5), "", owner, car, "documents:write")
			require.Equal(t, http.StatusOK, status, body)
			assert.Equal(t, []any{"documents:write"}, body["live"])
			assert.Equal(t, []any{delegation.ControlURI(owner, car)}, body["chain"], "the opening is the root")
			assert.Nil(t, body["historical"], "a write reads nothing")
			status, body = h.authorize(day(5), "", owner, car, "documents:read")
			require.Equal(t, http.StatusOK, status, body)
			assert.True(t, window(t, body, "documents:read").Contains(day(5)))
			assert.Nil(t, body["live"])
			status, body = h.authorize(day(5), "", owner, car, "documents:write", "documents:read")
			require.Equal(t, http.StatusOK, status, body)
			assert.Equal(t, []any{"documents:write"}, body["live"])
			assert.True(t, window(t, body, "documents:read").Contains(day(5)))

			// Somebody who never controlled the car holds neither.
			for _, ability := range []string{"documents:write", "documents:read"} {
				status, body = h.authorize(day(5), "", stranger, car, ability)
				assert.Equal(t, http.StatusForbidden, status, body)
				assert.Equal(t, CodeNotCovered, body["code"], ability)
			}

			// No delegation carries documents:write, alone or beside a read.
			grant := func(abilities ...string) delegation.Record {
				return delegation.Record{
					Type: delegation.TypeDelegation, From: owner, To: app, Covers: delegation.Covers{Vehicle: car},
					Abilities:  abilities,
					DataWindow: delegation.Window{From: tp(day(1))}, Validity: delegation.Window{From: tp(day(1))},
					Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1),
				}
			}
			// The SDK's encoder refuses to write one, so it is crafted by hand: a
			// read grant with the write's action in place of the read's.
			for _, abilities := range [][]string{{"documents:read"}, {"telemetry:read", "documents:read"}} {
				rec := grant(abilities...)
				read, err := odrl.Marshal(&rec, "")
				require.NoError(t, err)
				crafted := bytes.ReplaceAll(read, []byte(odrl.Action("documents:read")), []byte(odrl.Action("documents:write")))
				require.NotEqual(t, read, crafted)
				status, body = h.do(http.MethodPut, "/orgs/"+owner+"/"+delegation.CollectionDelegation+"/docs-write", owner, crafted)
				assert.Equal(t, http.StatusBadRequest, status, body)
				assert.Contains(t, body["error"], "documents:write")
			}
			// An app reads the car's documents under a grant, as before, and that
			// grant writes nothing.
			status, body = h.do(http.MethodPut, "/orgs/"+owner+"/"+delegation.CollectionDelegation+"/docs-read", owner, grant("documents:read"))
			require.Equal(t, http.StatusCreated, status, body)
			readURI := body["uri"].(string)
			status, body = h.authorize(day(5), readURI, app, car, "documents:read")
			require.Equal(t, http.StatusOK, status, body)
			assert.True(t, window(t, body, "documents:read").Contains(day(5)))
			status, body = h.authorize(day(5), readURI, app, car, "documents:write")
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, CodeNotCovered, body["code"])

			// The owner sells the car on day 12.
			h.clock = day(12)
			salt, err := control.NewSalt()
			require.NoError(t, err)
			opening := control.Opening{Controller: buyer, Era: 1, Salt: salt}
			commitment, err := control.Commit(opening)
			require.NoError(t, err)
			h.directory.mu.Lock()
			eras := h.directory.states[car].Eras
			eras[0].End = new(day(12))
			h.directory.states[car].Eras = append(eras, control.Era{Number: 1, Start: new(day(12)), Commitment: commitment})
			h.directory.mu.Unlock()
			status, body = h.do(http.MethodPut, "/orgs/"+buyer+"/"+delegation.CollectionVehicleControl+"/"+car, buyer, opening)
			require.Equal(t, http.StatusCreated, status, body)

			// The seller reads the documents of the years it owned the car, and
			// writes nothing more about it.
			status, body = h.authorize(day(13), "", owner, car, "documents:write")
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, CodeNotCovered, body["code"])
			status, body = h.authorize(day(13), "", owner, car, "documents:read")
			require.Equal(t, http.StatusOK, status, body)
			w := window(t, body, "documents:read")
			assert.True(t, w.Contains(day(5)))
			assert.False(t, w.Contains(day(13)))
			status, body = h.authorize(day(13), "", owner, car, "documents:write", "documents:read")
			require.Equal(t, http.StatusOK, status, body)
			assert.Nil(t, body["live"], "the read is answered, the write is not")

			// The buyer writes from the sale on, and reads from it.
			status, body = h.authorize(day(13), "", buyer, car, "documents:write", "documents:read")
			require.Equal(t, http.StatusOK, status, body)
			assert.Equal(t, []any{"documents:write"}, body["live"])
			assert.Equal(t, []any{delegation.ControlURI(buyer, car)}, body["chain"])
			w = window(t, body, "documents:read")
			assert.True(t, w.Contains(day(13)))
			assert.False(t, w.Contains(day(5)))
		})
	}
}

// documents:write is a live ability, so it goes through custody like the
// controller's other live abilities: a hold suspends what it claims
// exclusively. A rental claims the commands (spec §12.2: custody keys off
// actuation), and since no delegation can carry documents:write, no hold can
// claim it: the operator still names its car while a renter drives it, and the
// renter, whose grants never carried it, writes nothing. A member writes the
// org's car's documents through a role that carries the ability, as the org.
func TestControllerDocumentsUnderCustody(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	car := carOf(org)
	h.fleet(org)
	h.clock = day(9)
	driving := rental(org)
	h.commitGrants(org, h.compile(&driving, day(11)))

	status, body := h.authorize(day(11), "", org, car, "documents:write", "command:lock")
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, []any{"documents:write"}, body["live"])
	assert.Equal(t, []any{"command:lock"}, body["suspended"])

	custodyURI := "at://" + org + "/" + delegation.TypeDelegation + "/bk-1:rental:custody"
	status, body = h.authorize(day(11), custodyURI, renter, car, "command:unlock")
	require.Equal(t, http.StatusOK, status, body, "the renter holds the car")
	status, body = h.authorize(day(11), custodyURI, renter, car, "documents:write")
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, CodeNotCovered, body["code"])
	status, body = h.authorize(day(11), "", renter, car, "documents:write")
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, CodeNotCovered, body["code"], "custody is not control")

	// The admin's role does not carry documents:write; a clerk's does.
	clerk := org + "-clerk"
	status, body = h.authorize(day(11), "", admin, car, "documents:write")
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, CodeNotCovered, body["code"])
	h.grantRole(org, roleRecord(org, clerk, delegation.Covers{Inherit: true}, "documents:write", "documents:read"))
	status, body = h.authorize(day(11), "", clerk, car, "documents:write")
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, []any{"documents:write"}, body["live"])
	assert.Equal(t, []any{delegation.ControlURI(org, car)}, body["chain"], "the clerk acts as the org")
}
