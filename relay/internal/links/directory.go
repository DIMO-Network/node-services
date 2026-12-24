package links

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"
)

// Directory reads the address vehicles publish from the DID directory. It never
// writes there, and nothing here dials what a document names.
type Directory struct {
	// URL is the directory's base URL, and HTTP the client for it.
	URL   string
	HTTP  *http.Client
	Store *Store
	Log   *slog.Logger
	// PageSize is the lines asked for at once; 0 is 500.
	PageSize int
	// Pace bounds the sweep's reads; nil is 20 a second, a tenth of what the
	// directory allows one address.
	Pace *rate.Limiter
}

// ErrDeleted is a DID that is deactivated for good.
var ErrDeleted = errors.New("the vehicle DID is deactivated")

// maxDocument is more than a document can be: one operation is at most 16 KB.
const maxDocument = 1 << 20

// maxPage is far more than PageSize operations. Tests shorten it.
var maxPage int64 = 64 << 20

// Address is what did's document publishes now, "" for none, asked past every
// cache.
func (d *Directory) Address(ctx context.Context, did string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(d.URL, "/")+"/"+did, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("directory: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusGone:
		return "", ErrDeleted
	default:
		return "", fmt.Errorf("directory: status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDocument+1))
	if err != nil {
		return "", fmt.Errorf("directory: %w", err)
	}
	if len(b) > maxDocument {
		return "", errors.New("directory: the document is too large")
	}
	var doc struct {
		ID      string `json:"id"`
		Service []struct {
			ID              string `json:"id"`
			Type            string `json:"type"`
			ServiceEndpoint string `json:"serviceEndpoint"`
		} `json:"service"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return "", fmt.Errorf("directory: %w", err)
	}
	if doc.ID != did {
		return "", errors.New("directory: answered with another DID's document")
	}
	for _, s := range doc.Service {
		if s.ID == "#"+StorageServiceID || s.ID == did+"#"+StorageServiceID {
			return PublishedAddress(s.Type, s.ServiceEndpoint), nil
		}
	}
	return "", nil
}

type exportLine struct {
	Seq       int64  `json:"seq"`
	DID       string `json:"did"`
	Operation struct {
		Type     string `json:"type"`
		Services map[string]struct {
			Type     string `json:"type"`
			Endpoint string `json:"endpoint"`
		} `json:"services"`
	} `json:"operation"`
}

// change is what l says of its DID. A line holds the DID's whole new state, so
// one without the service took the address away, as a transfer does.
func (l exportLine) change() Change {
	s := l.Operation.Services[StorageServiceID]
	return Change{DID: l.DID, Address: PublishedAddress(s.Type, s.Endpoint), Deleted: l.Operation.Type == "plc_tombstone"}
}

// Follow reads the directory's feed from the stored cursor to its head and
// writes what it says of linked vehicles. Reaching the head is a complete
// address check. The first time ever it starts at the head: nothing is linked.
func (d *Directory) Follow(ctx context.Context) error {
	c, ok, err := d.Store.Checks(ctx)
	if err != nil {
		return err
	}
	if !ok {
		_, head, err := d.page(ctx, math.MaxInt64)
		if err != nil {
			return err
		}
		return d.Store.StartFeed(ctx, head)
	}
	for cur := c.FeedSeq; ; {
		lines, head, err := d.page(ctx, cur)
		if err != nil {
			return err
		}
		if head < cur {
			// The directory lost operations, as when it is restored from a backup.
			// Its new ones will take numbers this cursor is past, so going on from
			// here would miss them for good: start at its head and read every
			// document, which is a complete check too.
			d.Log.Error("the directory's feed went back; reading every document again", "cursor", cur, "head", head)
			if err := d.Store.Apply(ctx, nil, head); err != nil {
				return err
			}
			return d.Sweep(ctx)
		}
		// The last state of each DID in the page counts, and whether there was another
		// address before it.
		last := map[string]int{}
		var changes []Change
		for _, l := range lines {
			if l.Seq <= cur {
				return fmt.Errorf("directory feed: seq %d after %d", l.Seq, cur)
			}
			cur = l.Seq
			if i, ok := last[l.DID]; ok {
				c := l.change()
				c.Moved = changes[i].Moved || changes[i].Address != c.Address
				changes[i] = c
				continue
			}
			last[l.DID] = len(changes)
			changes = append(changes, l.change())
		}
		if len(lines) > 0 {
			if err := d.Store.Apply(ctx, changes, cur); err != nil {
				return err
			}
		}
		if cur >= head {
			return d.Store.AddressesOK(ctx)
		}
		if len(lines) == 0 {
			return fmt.Errorf("directory feed: nothing after %d, but its head is %d", cur, head)
		}
	}
}

// page is the feed's lines after seq, and its head.
func (d *Directory) page(ctx context.Context, after int64) ([]exportLine, int64, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	size := d.PageSize
	if size <= 0 {
		size = 500
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/export?after=%d&limit=%d", strings.TrimRight(d.URL, "/"), after, size), nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("directory feed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("directory feed: status %d", resp.StatusCode)
	}
	head, err := strconv.ParseInt(resp.Header.Get("X-Registry-Seq"), 10, 64)
	if err != nil {
		return nil, 0, errors.New("directory feed: no X-Registry-Seq")
	}
	body := &io.LimitedReader{R: resp.Body, N: maxPage}
	var lines []exportLine
	dec := json.NewDecoder(bufio.NewReader(body))
	for {
		var l exportLine
		err := dec.Decode(&l)
		if errors.Is(err, io.EOF) && body.N > 0 {
			return lines, head, nil
		}
		if body.N <= 0 {
			return nil, 0, errors.New("directory feed: the page is too large")
		}
		if err != nil {
			return nil, 0, fmt.Errorf("directory feed: %w", err)
		}
		lines = append(lines, l)
	}
}

// Sweep reads the document of every linked vehicle. With no error it is a
// complete address check. One that fails keeps its address, and the sweep goes on.
func (d *Directory) Sweep(ctx context.Context) error {
	linked, err := d.Store.Checked(ctx)
	if err != nil {
		return err
	}
	pace := d.Pace
	if pace == nil {
		pace = rate.NewLimiter(20, 5)
	}
	errs := make([]error, len(linked))
	var g errgroup.Group
	g.SetLimit(5)
	for i, l := range linked {
		if err := pace.Wait(ctx); err != nil {
			_ = g.Wait()
			return err
		}
		g.Go(func() error {
			address, err := d.Address(ctx, l.VehicleDID)
			switch {
			case errors.Is(err, ErrDeleted):
				errs[i] = d.Store.StopDeleted(ctx, l.VehicleDID)
			case err != nil:
				errs[i] = err
			default:
				errs[i] = d.Store.SetAddress(ctx, l, address)
			}
			return nil
		})
	}
	_ = g.Wait()
	failed := 0
	var first error
	for _, err := range errs {
		if err != nil {
			failed++
			if first == nil {
				first = err
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("address sweep: %d of %d documents not read, the first: %w", failed, len(linked), first)
	}
	return d.Store.AddressesOK(ctx)
}
