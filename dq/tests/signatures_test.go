package tests

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gqlhandler "github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
	"github.com/DIMO-Network/node-services/dq/internal/graph"
	"github.com/DIMO-Network/node-services/dq/internal/repositories"
	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
)

type oneKey struct{ k *didkey.PublicKey }

func (o oneKey) Key(context.Context, string) (*didkey.PublicKey, error) { return o.k, nil }

// What the API answers about an event is enough to verify the source's signature,
// if the source wrote data the way a JSON answer carries it: without white space,
// and with <, >, &, U+2028 and U+2029 escaped. An answer has these no other way,
// whatever is stored.
func TestSignaturesVerifyFromTheAPI(t *testing.T) {
	svc := newLakeService(t, t.TempDir())
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub, err := didkey.FromECDSA(&key.PublicKey)
	require.NoError(t, err)
	signer := provenance.Signer{Key: key, KID: sourceRelay + "#signing"}

	repo, err := repositories.NewRepository(repositories.ComposeBackend(duck.NewLakeQueries(svc), nil))
	require.NoError(t, err)
	cfg := graph.Config{Resolvers: &graph.Resolver{SignalRepo: repo, EventService: duck.NewLakeEventService(svc, nil, nil, "")}}
	cfg.Directives.RequiresVehicleToken = passDirective
	cfg.Directives.IsSignal = passDirective
	cfg.Directives.HasAggregation = passDirective
	cfg.Directives.McpHide = passDirective
	cfg.Directives.RequiresAllOfPrivileges = passPrivilegeDirective
	cfg.Directives.RequiresOneOfPrivilege = passPrivilegeDirective
	srv := gqlhandler.New(graph.NewExecutableSchema(cfg))
	srv.AddTransport(transport.POST{})
	token := &tokenclaims.Token{Grants: []tokenclaims.Grant{{Subject: sourceVehicle, Abilities: []string{tokenclaims.AbilityRawRead}}}}

	marshaled, err := json.Marshal(map[string]any{"text": "<&>\u2028 \x00 é 🚗", "n": []any{1e21, 5e-324, 1e-7, 1.7976931348623157e308, uint64(1<<64 - 1)}})
	require.NoError(t, err)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second).Add(7 * time.Millisecond)
	for name, tc := range map[string]struct {
		data  string
		holds bool
	}{
		"as Go's encoding/json writes it": {string(marshaled), true},
		"numbers and escapes as they are": {`{"b":1.10,"a":-0,"c":1.0e+2,"d":"\u00e9\/","b":2}`, true},
		"white space":                     {`{"a": 1}`, false},
		"a bare <":                        {`{"a":"<"}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := provenance.Header{ID: name, Source: sourceRelay, Producer: "serial:1", Subject: sourceVehicle, Type: "dimo.status",
				Time: at, DataVersion: "default/v1.0", DataContentType: "application/json"}
			jws, err := signer.Sign(h, []byte(tc.data))
			require.NoError(t, err)
			extras, err := json.Marshal(map[string]string{provenance.SourceSignatureAttr: jws})
			require.NoError(t, err)
			_, err = svc.DB().ExecContext(t.Context(),
				`INSERT INTO lake.raw_events (subject, "time", type, id, source, producer, data_content_type, data_version, extras, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				h.Subject, h.Time, h.Type, h.ID, h.Source, h.Producer, h.DataContentType, h.DataVersion, string(extras), tc.data)
			require.NoError(t, err)

			body, err := json.Marshal(map[string]any{
				"query":     `query($s: String!, $id: String) { latestCloudEvent(subject: $s, filter: {id: $id}) { header { id source producer subject type time dataversion datacontenttype sourcesignature } data } }`,
				"variables": map[string]string{"s": sourceVehicle, "id": h.ID},
			})
			require.NoError(t, err)
			req := httptest.NewRequestWithContext(context.WithValue(t.Context(), graph.ClaimsContextKey{}, token), http.MethodPost, "/", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			var answer struct {
				Data struct {
					LatestCloudEvent struct {
						Header struct {
							ID, Source, Producer, Subject, Type, DataVersion, DataContentType, SourceSignature string
							Time                                                                               time.Time
						}
						Data json.RawMessage
					}
				}
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer), rec.Body)
			got := answer.Data.LatestCloudEvent
			require.Equal(t, h.ID, got.Header.ID, rec.Body)
			_, err = provenance.Verify(t.Context(), oneKey{pub}, provenance.Header{
				ID: got.Header.ID, Source: got.Header.Source, Producer: got.Header.Producer, Subject: got.Header.Subject, Type: got.Header.Type,
				Time: got.Header.Time, DataVersion: got.Header.DataVersion, DataContentType: got.Header.DataContentType,
			}, got.Data, provenance.Signatures{Source: got.Header.SourceSignature})
			if tc.holds {
				assert.NoError(t, err, "%s", got.Data)
			} else {
				assert.ErrorIs(t, err, provenance.ErrBadSignature, "%s", got.Data)
			}
		})
	}
}
