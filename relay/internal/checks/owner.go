// Package checks asks others whether a vehicle may still be sent: identity-api
// who owns the NFT, and the org host whether its controller granted the relay.
package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/relay/internal/links"
)

// Identity asks identity-api who owns vehicles.
type Identity struct {
	// URL is its GraphQL endpoint.
	URL  string
	HTTP *http.Client
}

// ownersAtOnce is how many vehicles one request asks about.
const ownersAtOnce = 100

// maxAnswer bounds an answer about ownersAtOnce vehicles, at about 100 bytes each.
const maxAnswer = 1 << 20

var addressPattern = regexp.MustCompile(`^0x[0-9a-f]{40}$`)

// Address is s as an address in lower case, or "" if it is none.
func Address(s string) string {
	s = strings.ToLower(s)
	if !addressPattern.MatchString(s) || s == "0x0000000000000000000000000000000000000000" {
		return ""
	}
	return s
}

// Owners is the owner of each token, in lower case, "" for a token that does not
// exist or no longer does. Any other doubt about any of them is an error, and
// then nothing is known.
func (i *Identity) Owners(ctx context.Context, tokens []uint64) (map[uint64]string, error) {
	if len(tokens) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var q strings.Builder
	q.WriteString("{")
	for _, t := range tokens {
		fmt.Fprintf(&q, " v%d: vehicle(tokenId: %d) { tokenId owner }", t, t)
	}
	q.WriteString(" }")
	body, err := json.Marshal(map[string]string{"query": q.String()})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := i.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("identity-api: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, fmt.Errorf("identity-api: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("identity-api: status %d", resp.StatusCode)
	}
	if len(b) > maxAnswer {
		return nil, errors.New("identity-api: the answer is too large")
	}
	var out struct {
		Data map[string]*struct {
			TokenID uint64 `json:"tokenId"`
			Owner   string `json:"owner"`
		} `json:"data"`
		Errors []struct {
			Path       []any          `json:"path"`
			Extensions map[string]any `json:"extensions"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("identity-api: %w", err)
	}
	// Only NOT_FOUND, for the vehicle itself, means there is none.
	gone := map[string]bool{}
	for _, e := range out.Errors {
		alias, _ := first(e.Path).(string)
		if e.Extensions["code"] != "NOT_FOUND" || len(e.Path) != 1 || alias == "" {
			return nil, errors.New("identity-api: the answer has errors")
		}
		gone[alias] = true
	}
	owners := make(map[uint64]string, len(tokens))
	for _, t := range tokens {
		alias := "v" + strconv.FormatUint(t, 10)
		v := out.Data[alias]
		switch {
		case v == nil && gone[alias]:
			owners[t] = ""
		case v == nil || gone[alias] || v.TokenID != t || Address(v.Owner) == "":
			return nil, fmt.Errorf("identity-api: no clear answer about vehicle %s", alias)
		default:
			owners[t] = Address(v.Owner)
		}
	}
	return owners, nil
}

func first(path []any) any {
	if len(path) == 0 {
		return nil
	}
	return path[0]
}

// doubtful is whether n of asked is more than happens to vehicles at once.
func doubtful(n, asked int) bool { return n >= 10 && 2*n > asked }

// OwnerNow is token's owner, "" for none. While identity-api reads the chain again
// it may name a former one. So it is asked about connected vehicles too, as many
// as fit in the request, and when it doesn't know most of them that is an error.
// Another owner of them says nothing here: it may be a fleet that moved to another
// wallet and is connecting again.
func (i *Identity) OwnerNow(ctx context.Context, s *links.Store, token uint64) (string, error) {
	linked, err := s.Checked(ctx)
	if err != nil {
		return "", err
	}
	tokens := []uint64{token}
	for _, l := range linked {
		if len(tokens) == ownersAtOnce {
			break
		}
		if l.TokenID != token {
			tokens = append(tokens, l.TokenID)
		}
	}
	owners, err := i.Owners(ctx, tokens)
	if err != nil {
		return "", err
	}
	missing := 0
	for _, t := range tokens[1:] {
		if owners[t] == "" {
			missing++
		}
	}
	if doubtful(missing, len(tokens)-1) {
		return "", fmt.Errorf("identity-api knows nothing of %d of %d connected vehicles", missing, len(tokens)-1)
	}
	return owners[token], nil
}

// OwnerPass asks for the owner of every linked vehicle and stops those that
// belong to somebody else now, or to nobody. One that was stopped so and belongs
// to its owner again goes on, from then: it was sold and bought back, or
// identity-api was behind. A request that fails marks nothing, and the pass goes
// on; only a pass without one counts as complete.
//
// Vehicles are sold and burned one by one. When identity-api says that over half of
// those it answered for don't exist or belong to somebody else, and ten or more
// (doubtful), it is behind, as when it reads the chain again from the start and
// comes by every former owner. That stops none, and is no complete pass either. But
// when all of them went from one wallet to another, that is one owner's doing.
func OwnerPass(ctx context.Context, s *links.Store, i *Identity) error {
	all, err := s.Returning(ctx)
	if err != nil {
		return err
	}
	var failed error
	var changed, back []links.Link
	asked, missing, moves := 0, 0, map[[2]string]bool{}
	for len(all) > 0 {
		some := all[:min(ownersAtOnce, len(all))]
		all = all[len(some):]
		tokens := make([]uint64, len(some))
		for n, l := range some {
			tokens[n] = l.TokenID
		}
		owners, err := i.Owners(ctx, tokens)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failed = err
			continue
		}
		for _, l := range some {
			now := owners[l.TokenID]
			if l.State == links.Stopped {
				if now == l.Owner {
					back = append(back, l)
				}
				continue
			}
			asked++
			if now == "" {
				missing++
			}
			if now != l.Owner {
				changed = append(changed, l)
				moves[[2]string{l.Owner, now}] = true
			}
		}
		if err := s.OwnersSeen(ctx, tokens); err != nil {
			return err
		}
	}
	if doubtful(len(changed), asked) && (missing > 0 || len(moves) > 1) {
		return fmt.Errorf("owner pass: of %d vehicles identity-api knows nothing of %d and another owner of %d; none is stopped", asked, missing, len(changed)-missing)
	}
	for _, l := range changed {
		if err := s.StopOwner(ctx, l); err != nil {
			return err
		}
	}
	// While it is behind it may name the owner of before a sale that is over.
	if len(changed) == 0 && failed == nil {
		for _, l := range back {
			if err := s.OwnerBack(ctx, l); err != nil {
				return err
			}
		}
	}
	if failed != nil {
		return fmt.Errorf("owner pass: %w", failed)
	}
	return s.OwnersOK(ctx)
}
