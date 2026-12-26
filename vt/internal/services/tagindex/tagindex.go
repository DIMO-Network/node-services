// Package tagindex keeps, for every webhook subscribed to a tag, the vehicles
// that are in the tag now: what lets a reading of a vehicle find the webhooks
// that cover it through a tag, without a subscription for the vehicle.
//
// The org host says who is in a tag. For each tag subscription of an enabled
// webhook the index asks its POST /authorize, tag form, for the vehicles the
// subscription's delegation covers for the webhook's owner, page by page, and
// asks again every Config.Every. Each replica keeps its own.
//
// The index only says where to look. Whether a reading is the owner's to
// receive is still asked for each one, under the same delegation
// (access.Checker.CheckUnder), so a vehicle the index still holds after it left
// the tag is sent nothing stamped after it left, once the answer remembered
// for it is asked for again.
package tagindex

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"
)

const (
	// DefaultEvery is how often the members of every tag are asked for again.
	DefaultEvery = time.Minute
	// pageSize is how many vehicles one request asks for. The org host gives
	// fewer when its own page is smaller.
	pageSize = 100
	// askAtOnce is how many subscriptions are asked about at a time. The pages
	// of one are asked for one after the other.
	askAtOnce = 4
	// pageTimeout is how long one page may take, and subscriptionTimeout all the
	// pages of one subscription.
	pageTimeout         = 10 * time.Second
	subscriptionTimeout = time.Minute
	// maxPages ends the paging of a host whose cursor never runs out.
	maxPages = 10000
	// lateReadings is how long a vehicle stays in the index after the tag's
	// delegation stopped covering it, for its readings from before that to
	// arrive. Each is still checked by its own timestamp.
	lateReadings = 5 * time.Minute
	// warnEvery is how often a host that gives no answer is logged.
	warnEvery = time.Minute
)

// Match is one webhook that covers a vehicle through a tag.
type Match struct {
	TriggerID string
	// Tag is the tag the vehicle is in, and Delegation the grant the webhook's
	// owner holds over it: the one to check a reading under.
	Tag        string
	Delegation string
}

// Repository reads the tag subscriptions to keep members for.
type Repository interface {
	InternalGetAllTagSubscriptions(ctx context.Context) ([]*models.TagSubscription, error)
}

// Host is the org host's tag form of /authorize (access.OrgHost.AuthorizeTag).
type Host interface {
	AuthorizeTag(ctx context.Context, uri, caller, tag string, abilities []string, after string, limit int) (*access.TagAnswer, error)
}

// Config says how the index asks.
type Config struct {
	// Every is how often all members are asked for again: the bound on how long
	// a vehicle that joined a tag waits for its first webhook. Zero is
	// DefaultEvery.
	Every time.Duration
}

// question is what the org host is asked for one subscription. Webhooks of
// one owner on the same tag, grant and abilities share it, and are asked
// about once.
type question struct {
	owner, tag, delegation string
	// abilities are sorted and joined, to compare.
	abilities string
}

func (q question) abilityList() []string { return strings.Split(q.abilities, ",") }

// Index is the vehicles of every subscribed tag. Lookup is safe to call while
// it refreshes.
type Index struct {
	repo  Repository
	host  Host
	every time.Duration
	log   zerolog.Logger
	nudge chan struct{}

	// refreshing is held for a whole refresh, so that one that asked earlier
	// can't replace what a later one was told. It guards members and warnedAt.
	refreshing sync.Mutex
	// members has, for each question asked so far, the vehicles of its last
	// answer, sorted.
	members  map[question][]string
	warnedAt time.Time

	mu        sync.RWMutex
	byVehicle map[string][]Match
}

// New builds an empty Index. Nothing is asked until Refresh or Run.
func New(repo Repository, host Host, cfg Config, log zerolog.Logger) *Index {
	if cfg.Every <= 0 {
		cfg.Every = DefaultEvery
	}
	return &Index{
		repo:      repo,
		host:      host,
		every:     cfg.Every,
		log:       log.With().Str("component", "tagindex").Logger(),
		nudge:     make(chan struct{}, 1),
		members:   map[question][]string{},
		byVehicle: map[string][]Match{},
	}
}

// Lookup returns the webhooks that cover the vehicle through a tag, each
// once. Do not modify the returned slice: it is shared with other callers.
func (x *Index) Lookup(vehicleDID string) []Match {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.byVehicle[vehicleDID]
}

// ScheduleRefresh has Run read the tag subscriptions again soon: after one
// was made or removed, or a webhook switched on or off. Only a subscription
// the index has not asked about yet is asked about then, and the others keep
// their members until the next round, so that a burst of changes to webhooks
// is not a burst of questions to the org host.
func (x *Index) ScheduleRefresh() {
	select {
	case x.nudge <- struct{}{}:
	default:
	}
}

// Run refreshes the index every Config.Every, and sooner after
// ScheduleRefresh, until ctx is done.
func (x *Index) Run(ctx context.Context) {
	ticker := time.NewTicker(x.every)
	defer ticker.Stop()
	for {
		all := false
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			all = true
		case <-x.nudge:
		}
		var err error
		if all {
			err = x.Refresh(ctx)
		} else {
			err = x.refresh(ctx, false)
		}
		if err != nil && ctx.Err() == nil {
			x.log.Error().Err(err).Msg("failed to refresh the members of the subscribed tags")
		}
	}
}

// Refresh asks for the members of every subscribed tag and swaps the index
// for the answers. A subscription the org host gives no answer for keeps the
// members it had, and one whose delegation the host refuses has none. An
// error is a failure to read the subscriptions: the index is then as it was.
func (x *Index) Refresh(ctx context.Context) error {
	return x.refresh(ctx, true)
}

func (x *Index) refresh(ctx context.Context, all bool) error {
	x.refreshing.Lock()
	defer x.refreshing.Unlock()

	subs, err := x.repo.InternalGetAllTagSubscriptions(ctx)
	if err != nil {
		return fmt.Errorf("failed to read the tag subscriptions: %w", err)
	}
	asked := map[question][]string{}
	var order []question
	for _, sub := range subs {
		q, ok := questionOf(sub)
		if !ok {
			continue
		}
		if _, seen := asked[q]; !seen {
			asked[q] = nil
			order = append(order, q)
		}
	}

	var (
		mu          sync.Mutex
		unavailable int
		lastErr     error
	)
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(askAtOnce)
	for _, q := range order {
		had, known := x.members[q]
		if known && !all {
			// Under the lock: questions asked earlier in this loop answer meanwhile.
			mu.Lock()
			asked[q] = had
			mu.Unlock()
			continue
		}
		group.Go(func() error {
			vehicles, err := x.ask(groupCtx, q, had)
			var refusal *access.Refusal
			outcome := "ok"
			switch {
			case errors.As(err, &refusal):
				// The row stays: the grant may be given again under the same record.
				outcome, vehicles = "refused", nil
				x.log.Debug().Str("tag", q.tag).Str("delegation", q.delegation).Str("code", refusal.Code).Msg("the org host refuses a tag subscription's delegation")
			case err != nil:
				outcome, vehicles = "unavailable", had
			}
			countRefresh(outcome)
			mu.Lock()
			defer mu.Unlock()
			asked[q] = vehicles
			if outcome == "unavailable" {
				unavailable++
				lastErr = err
			}
			return nil
		})
	}
	_ = group.Wait() // the goroutines only return nil
	if err := ctx.Err(); err != nil {
		// Stopped half way: what was not asked is not known to be empty.
		return err
	}
	if unavailable > 0 && time.Since(x.warnedAt) >= warnEvery {
		x.warnedAt = time.Now()
		x.log.Warn().Err(lastErr).Int("subscriptions", unavailable).Int("of", len(order)).
			Msg("the org host gave no answer about the members of subscribed tags; they keep the members they had")
	}

	byVehicle := map[string][]Match{}
	for _, sub := range subs {
		q, ok := questionOf(sub)
		if !ok {
			continue
		}
		for _, vehicle := range asked[q] {
			// A webhook with two tags that hold the vehicle covers it once.
			if slices.ContainsFunc(byVehicle[vehicle], func(m Match) bool { return m.TriggerID == sub.TriggerID }) {
				continue
			}
			byVehicle[vehicle] = append(byVehicle[vehicle], Match{TriggerID: sub.TriggerID, Tag: sub.Tag, Delegation: sub.Delegation})
		}
	}
	x.members = asked
	x.mu.Lock()
	x.byVehicle = byVehicle
	x.mu.Unlock()
	membersGauge.Set(float64(len(byVehicle)))
	subscriptionsGauge.Set(float64(len(order)))
	return nil
}

// questionOf is what to ask for sub, or false for a row without its trigger.
func questionOf(sub *models.TagSubscription) (question, bool) {
	if sub.R == nil || sub.R.Trigger == nil {
		return question{}, false
	}
	abilities := slices.Clone(triggersrepo.Abilities(sub.R.Trigger))
	slices.Sort(abilities)
	return question{
		owner:      sub.R.Trigger.OwnerDid,
		tag:        sub.Tag,
		delegation: sub.Delegation,
		abilities:  strings.Join(abilities, ","),
	}, true
}

// ask pages through the vehicles q's delegation covers and returns those it
// covers now, sorted. had are the vehicles of the answer before. An error is
// an *access.Refusal, or no answer.
func (x *Index) ask(ctx context.Context, q question, had []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, subscriptionTimeout)
	defer cancel()
	abilities := q.abilityList()
	var vehicles []string
	after := ""
	for page := 0; ; page++ {
		if page == maxPages {
			return nil, fmt.Errorf("%w: the pages of %s do not end", access.ErrUnavailable, q.tag)
		}
		answer, err := x.page(ctx, q, abilities, after)
		if err != nil {
			return nil, err
		}
		for _, needed := range abilities {
			if !slices.Contains(answer.Abilities, needed) {
				// The webhook needs every one, and a vehicle's windows are for these alone.
				return nil, &access.Refusal{Code: "not_covered", Message: "the delegation does not give " + needed + " over the tag"}
			}
		}
		for _, cov := range answer.Vehicles {
			if cov != nil && cov.Vehicle != "" && covered(cov, abilities, answer.At) {
				vehicles = append(vehicles, cov.Vehicle)
			}
		}
		// The host could not say for these in one request. Nothing was said
		// against them either.
		for _, vehicle := range answer.Unread {
			if _, found := slices.BinarySearch(had, vehicle); found {
				vehicles = append(vehicles, vehicle)
			}
		}
		if answer.Next == "" {
			break
		}
		if answer.Next <= after {
			return nil, fmt.Errorf("%w: the org host's cursor for %s went from %q to %q", access.ErrUnavailable, q.tag, after, answer.Next)
		}
		after = answer.Next
	}
	slices.Sort(vehicles)
	return slices.Compact(vehicles), nil
}

func (x *Index) page(ctx context.Context, q question, abilities []string, after string) (*access.TagAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, pageTimeout)
	defer cancel()
	return x.host.AuthorizeTag(ctx, q.delegation, q.owner, q.tag, abilities, after, pageSize)
}

// covered reports whether the delegation gives every ability over the
// vehicle's data of now, or did until lateReadings ago. The host also lists
// the vehicles that left the tag, with the times they were in it.
func covered(cov *delegation.Coverage, abilities []string, now time.Time) bool {
	for _, at := range []time.Time{now, now.Add(-lateReadings)} {
		if !slices.ContainsFunc(abilities, func(ability string) bool { return !cov.Historical[ability].Contains(at) }) {
			return true
		}
	}
	return false
}
