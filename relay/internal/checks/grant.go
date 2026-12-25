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

	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"

	"github.com/DIMO-Network/node-services/relay/internal/links"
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

// said is what the org host says about a vehicle.
type said struct {
	given bool
	// over is whether it holds a grant of the controller's that was taken back, or whose
	// time is over. One that lost its records can't say that.
	over bool
}

// Given is whether controller granted the relay telemetry:write over vehicle and
// controls vehicle now. An error is "can't tell".
func (g *Grants) Given(ctx context.Context, controller, vehicle string) (bool, error) {
	s, err := g.ask(ctx, controller, vehicle)
	return s.given, err
}

func (g *Grants) ask(ctx context.Context, controller, vehicle string) (said, error) {
	if controller == "" || vehicle == "" {
		return said{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tok, err := g.Token(ctx)
	if err != nil {
		return said{}, fmt.Errorf("sign in for the org host: %w", err)
	}
	u := strings.TrimRight(g.OrgHost, "/") + "/me/delegations"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"?"+url.Values{"vehicle": {vehicle}, "assigner": {controller}}.Encode(), nil)
	if err != nil {
		return said{}, err
	}
	proof, err := g.Key.Proof(http.MethodGet, u, tok, time.Now())
	if err != nil {
		return said{}, err
	}
	req.Header.Set("Authorization", dpop.TokenType+" "+tok)
	req.Header.Set(dpop.HeaderName, proof)
	resp, err := g.HTTP.Do(req)
	if err != nil {
		return said{}, fmt.Errorf("org host: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return said{}, fmt.Errorf("org host: status %d", resp.StatusCode)
	}
	s, err := scan(json.NewDecoder(io.LimitReader(resp.Body, maxGrants)), controller, vehicle)
	if err != nil {
		return said{}, fmt.Errorf("org host: %w", err)
	}
	return s, nil
}

// scan reads {"delegations": [...], "vehicle": ...} until an entry gives.
func scan(dec *json.Decoder, controller, vehicle string) (s said, err error) {
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return said{}, errors.Join(errors.New("not an object"), err)
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return said{}, err
		}
		if key != "delegations" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return said{}, err
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return said{}, errors.Join(errors.New("delegations is not a list"), err)
		}
		for dec.More() {
			var d inbound
			if err := dec.Decode(&d); err != nil {
				return said{}, err
			}
			if d.gives(controller, vehicle) {
				return said{given: true}, nil
			}
			repo, _, _, err := delegation.ParseURI(d.URI)
			s.over = s.over || err == nil && repo == controller && (d.Refused == "revoked" || d.Refused == "not_valid")
		}
		_, err = dec.Token() // the list's end: without it the answer was cut short
		return s, err
	}
	return said{}, errors.New("no delegations in the answer")
}

// The pace of GrantPass, in questions a second. The org host answers a hundred a
// second about one caller (did-directory/docs/README.md, "Capacity").
const (
	grantPace = 5
	catchUp   = 20 // when nothing may be sent before the pass is done
)

// grantsAtOnce is how many vehicles are judged together, once all of them were asked
// about.
const grantsAtOnce = 100

// askTime bounds one question of the pass. The org host gives up after 8 s.
const askTime = 10 * time.Second

// GrantPass asks the org host for the grant of every linked vehicle, spread over up
// to every, and writes down which has none: the node is its customer's machine, and
// may take events without asking. Without a grant for limit a link is stopped.
//
// What can't be asked says nothing, and is asked again in the next pass.
//
// Grants are taken back one by one, or by one fleet. When the org host finds none for
// over half of the vehicles it was asked about together, and ten or more (doubtful),
// it may have lost its records, and that isn't taken for a no. Two things clear the
// doubt: it holds the grant and says that it is over, or most vehicles of all other
// controllers still have theirs.
//
// The pass is complete when it is sure of half of all vehicles or more, or of most of
// those that one controller doesn't have: what some drivers write, or no longer write,
// must not stop all the others. It then stops those alone whose grant was last seen over
// links.MaxCheckAge ago, until it is seen again.
func GrantPass(ctx context.Context, s *links.Store, g *Grants, every, limit time.Duration) error {
	c, _, err := s.Checks(ctx)
	if err != nil {
		return err
	}
	linked, err := s.Checked(ctx)
	if err != nil {
		return err
	}
	// The same order in every pass, so that nobody's turn comes late. A DID is random,
	// so a fleet's vehicles are mostly not judged together.
	slices.SortFunc(linked, func(a, b links.Link) int { return strings.Compare(a.VehicleDID, b.VehicleDID) })
	perSecond := max(grantPace, float64(len(linked))/every.Seconds())
	if c.GrantAge > links.StartCheckAge {
		perSecond = max(catchUp, perSecond)
	}
	pace := rate.NewLimiter(rate.Limit(perSecond), 1)
	failed, doubted := 0, 0
	of, unsure := map[string]int{}, map[string]int{} // by controller
	for _, l := range linked {
		of[l.Controller]++
	}
	sure := func() bool {
		if 2*(failed+doubted) <= len(linked) {
			return true
		}
		for c, n := range unsure {
			if 2*(failed+doubted-n) < len(linked)-of[c] {
				return true
			}
		}
		return false
	}
	var first error
	parts := (len(linked) + grantsAtOnce - 1) / grantsAtOnce
	for i := range parts {
		some := linked[i*len(linked)/parts : (i+1)*len(linked)/parts]
		words, errs := make([]said, len(some)), make([]error, len(some))
		var asking errgroup.Group
		asking.SetLimit(5)
		for n, l := range some {
			if err := pace.Wait(ctx); err != nil {
				_ = asking.Wait()
				return err
			}
			asking.Go(func() error {
				ctx, cancel := context.WithTimeout(ctx, askTime)
				defer cancel()
				words[n], errs[n] = g.ask(ctx, l.Controller, l.VehicleDID)
				return nil
			})
		}
		_ = asking.Wait()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		believed := believe(some, words, errs)
		var seen []int64
		for n, l := range some {
			var err error
			switch {
			case errs[n] != nil:
				unsure[l.Controller]++
				if failed++; first == nil {
					first = errs[n]
				}
			case words[n].given && l.RefusedSince != nil:
				err = s.GrantFound(ctx, l)
			case words[n].given:
				seen = append(seen, int64(l.TokenID))
			case words[n].over || believed(l.Controller):
				err = s.GrantMissing(ctx, l, limit)
			default:
				unsure[l.Controller]++
				doubted++
			}
			if err != nil {
				return err
			}
		}
		if err := s.GrantsSeen(ctx, seen); err != nil {
			return err
		}
		if !slices.Contains(errs, nil) && !sure() {
			return fmt.Errorf("grant pass: the org host doesn't answer, its first error: %w", first)
		}
	}
	stopped := int64(0)
	if sure() {
		if stopped, err = s.GrantsOK(ctx, links.MaxCheckAge); err != nil {
			return err
		}
	}
	if failed+doubted == 0 {
		return nil
	}
	err = fmt.Errorf("grant pass: of %d vehicles, the org host didn't answer about %d, and finds no grant for %d, too many at once to believe it", len(linked), failed, doubted)
	if first != nil {
		err = fmt.Errorf("%w; its first error: %w", err, first)
	}
	if stopped > 0 {
		err = fmt.Errorf("%w; %d are stopped now, as their grant wasn't seen for too long", err, stopped)
	}
	return err
}

// believe is of which controllers' vehicles the org host is believed when it finds no
// grant. Those that had none before, or whose grant it says is over, don't count.
func believe(asked []links.Link, words []said, errs []error) func(controller string) bool {
	yes, no := map[string]int{}, map[string]int{}
	allYes, allNo := 0, 0
	for n, l := range asked {
		switch {
		case errs[n] != nil || l.RefusedSince != nil || words[n].over:
		case words[n].given:
			yes[l.Controller]++
			allYes++
		default:
			no[l.Controller]++
			allNo++
		}
	}
	return func(c string) bool { return !doubtful(allNo, allYes+allNo) || allYes-yes[c] > allNo-no[c] }
}
