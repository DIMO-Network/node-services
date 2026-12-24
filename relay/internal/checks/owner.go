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

// OwnerPass asks for the owner of every linked vehicle and stops those that
// belong to somebody else now, or to nobody. A request that fails marks nothing,
// and the pass goes on; only a pass without one counts as complete.
//
// Vehicles are burned one by one. When identity-api says that over half of those it
// answered for don't exist, and ten or more, it lost them, as when it reads the
// chain again from the start. That stops none, and is no complete pass either.
func OwnerPass(ctx context.Context, s *links.Store, i *Identity) error {
	linked, err := s.Checked(ctx)
	if err != nil {
		return err
	}
	var failed error
	var missing []links.Link
	asked := len(linked)
	for len(linked) > 0 {
		some := linked[:min(ownersAtOnce, len(linked))]
		linked = linked[len(some):]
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
			asked -= len(some) // it said nothing of these
			continue
		}
		for _, l := range some {
			if owners[l.TokenID] == "" {
				missing = append(missing, l)
			} else if owners[l.TokenID] != l.Owner {
				if err := s.StopOwner(ctx, l); err != nil {
					return err
				}
			}
		}
		if err := s.OwnersSeen(ctx, tokens); err != nil {
			return err
		}
	}
	if len(missing) >= 10 && 2*len(missing) > asked {
		return fmt.Errorf("owner pass: identity-api knows nothing of %d of %d vehicles; none is stopped", len(missing), asked)
	}
	for _, l := range missing {
		if err := s.StopOwner(ctx, l); err != nil {
			return err
		}
	}
	if failed != nil {
		return fmt.Errorf("owner pass: %w", failed)
	}
	return s.OwnersOK(ctx)
}
