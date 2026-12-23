package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
)

// Ability is what the relay needs over a vehicle: a node takes its events only
// with it.
const Ability = "telemetry:write"

// Grants asks the org host, as the relay, what the relay was granted.
type Grants struct {
	// OrgHost is its base URL.
	OrgHost string
	HTTP    *http.Client
	// Token is the relay's identity token for OrgHost, bound to Key.
	Token func(ctx context.Context) (string, error)
	Key   *dpop.Key
}

// maxGrants bounds what is read of the org host's answer, which is read one
// record at a time. It is asked for controller's grants only: anybody may write
// the relay any number of them that name somebody else's vehicle.
const maxGrants = 32 << 20

// inbound is what is needed of one entry of the org host's GET /me/delegations.
type inbound struct {
	URI       string          `json:"uri"`
	Tombstone json.RawMessage `json:"tombstone"`
	Record    struct {
		Assigner string `json:"assigner"`
	} `json:"record"`
	Coverage *struct {
		Vehicle string   `json:"vehicle"`
		Live    []string `json:"live"`
		Chain   []string `json:"chain"`
	} `json:"coverage"`
	Refused string `json:"refused"`
}

// gives is whether the entry lets the relay write vehicle's telemetry now
// because controller itself said so. The org host evaluates a record without a
// basis only against who controls the vehicle, so a live chain of one, written in
// controller's own repository, also proves that controller controls it.
func (d inbound) gives(controller, vehicle string) bool {
	if d.Refused != "" || d.Coverage == nil || (len(d.Tombstone) > 0 && string(d.Tombstone) != "null") {
		return false
	}
	repo, collection, _, err := delegation.ParseURI(d.URI)
	return err == nil && repo == controller && collection == delegation.CollectionDelegation && d.Record.Assigner == controller &&
		d.Coverage.Vehicle == vehicle && len(d.Coverage.Chain) == 1 && d.Coverage.Chain[0] == d.URI &&
		slices.Contains(d.Coverage.Live, Ability)
}

// Given is whether controller granted the relay telemetry:write over vehicle and
// controls vehicle now. An error is "can't tell".
func (g *Grants) Given(ctx context.Context, controller, vehicle string) (bool, error) {
	if controller == "" || vehicle == "" {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tok, err := g.Token(ctx)
	if err != nil {
		return false, fmt.Errorf("sign in for the org host: %w", err)
	}
	u := strings.TrimRight(g.OrgHost, "/") + "/me/delegations"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"?"+url.Values{"vehicle": {vehicle}, "assigner": {controller}}.Encode(), nil)
	if err != nil {
		return false, err
	}
	proof, err := g.Key.Proof(http.MethodGet, u, tok, time.Now())
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", dpop.TokenType+" "+tok)
	req.Header.Set(dpop.HeaderName, proof)
	resp, err := g.HTTP.Do(req)
	if err != nil {
		return false, fmt.Errorf("org host: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("org host: status %d", resp.StatusCode)
	}
	given, err := scan(json.NewDecoder(io.LimitReader(resp.Body, maxGrants)), controller, vehicle)
	if err != nil {
		return false, fmt.Errorf("org host: %w", err)
	}
	return given, nil
}

// scan reads {"delegations": [...], "vehicle": ...} until an entry gives.
func scan(dec *json.Decoder, controller, vehicle string) (bool, error) {
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false, errors.Join(errors.New("not an object"), err)
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return false, err
		}
		if key != "delegations" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return false, err
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return false, errors.Join(errors.New("delegations is not a list"), err)
		}
		for dec.More() {
			var d inbound
			if err := dec.Decode(&d); err != nil {
				return false, err
			}
			if d.gives(controller, vehicle) {
				return true, nil
			}
		}
		_, err = dec.Token() // the list's end: without it the answer was cut short
		return false, err
	}
	return false, errors.New("no delegations in the answer")
}
