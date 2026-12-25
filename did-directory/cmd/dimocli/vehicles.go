package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
)

const (
	deleteUsage = `usage:
  dimocli delete -vehicles <did|file> -erase [-yes]
  dimocli delete -vehicles <did|file> -keep-history [-yes]`
	grantUsage = `usage:
  dimocli grant -vehicles <did|file> -to <did> -abilities <ability,...> [-controller <did>] [-yes]`
	revokeUsage = `usage:
  dimocli revoke -vehicles <did|file> -to <did> [-controller <did>] [-yes]`
	vehiclesFlag = "the vehicles' DIDs: one, a comma-separated list, a file with one a line (or a CSV with them in the first column), or the list that relay connect keeps in ~/.dimo/keys/<controller>.vehicles.json, with those disconnected since"
)

// abilities are what grant hands out, each with what it lets somebody do.
var abilities = []struct{ name, does string }{
	{"telemetry:read", "read its signals, such as speed and charge, but no location"},
	{"location:precise", "read exactly where it is and was"},
	{"location:approximate", "read roughly where it is and was"},
	{"events:read", "read its events, such as hard braking"},
	{"documents:read", "read its documents"},
	{"raw:read", "read everything as it came from the vehicle, location included"},
	{"summary:read", "read summaries of its data"},
	{relayAbility, "send data for it to its node, as a relay does"},
}

// asker asks a question on the terminal. With yes it doesn't: a script said so.
func asker(yes bool) func(question string) bool {
	return func(question string) bool {
		if yes {
			return true
		}
		fmt.Printf("%s [y/N] ", question)
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		answer = strings.ToLower(strings.TrimSpace(answer))
		return answer == "y" || answer == "yes"
	}
}

// vehicleDIDs reads -vehicles. A file's first line that is no DID is a heading. A file
// may also be a vehicleBook.
func vehicleDIDs(v string) ([]string, error) {
	if v == "" {
		return nil, errors.New("-vehicles is required")
	}
	fields := strings.Split(v, ",")
	if !strings.HasPrefix(v, "did:") {
		b, err := os.ReadFile(v)
		if err != nil {
			return nil, fmt.Errorf("-vehicles is neither a DID nor a file: %w", err)
		}
		if fields, err = didsIn(b); err != nil {
			return nil, fmt.Errorf("%s: %w", v, err)
		}
	}
	var out []string
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if !did.IsValidDID(f) {
			return nil, fmt.Errorf("-vehicles: %s is not a vehicle's DID", printable(f))
		}
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("-vehicles: no DIDs")
	}
	return out, nil
}

// didsIn is what a file of -vehicles names.
func didsIn(file []byte) (out []string, err error) {
	file = bytes.TrimPrefix(file, []byte("\ufeff"))
	if bytes.HasPrefix(bytes.TrimSpace(file), []byte("{")) {
		var book vehicleBook
		if json.Unmarshal(file, &book) != nil { // its error may repeat a key file's content
			return nil, errors.New("it is JSON, but not the list that relay connect keeps")
		}
		for _, token := range book.numbers() {
			out = append(out, book[token].DID)
		}
		return out, nil
	}
	r := csv.NewReader(bytes.NewReader(file))
	r.FieldsPerRecord, r.Comment, r.TrimLeadingSpace = -1, '#', true
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	for i, row := range rows {
		if i == 0 && !strings.HasPrefix(strings.TrimSpace(row[0]), "did:") {
			continue
		}
		out = append(out, row[0])
	}
	return out, nil
}

// everyVehicles is after how many vehicles a long run says how far it is.
const everyVehicles = 50

// progress says how far a run over all vehicles is, now and then.
func progress(out io.Writer, done, all int, what string) {
	if done%everyVehicles == 0 && done < all {
		fmt.Fprintf(out, "-- %d of %d %s\n", done, all, what)
	}
}

// eachVehicle runs do for every vehicle and prints one line each. It reports how
// many failed.
func eachVehicle(ctx context.Context, out io.Writer, vehicles []string, do func(vehicle string) (string, error)) error {
	failed := 0
	for i, v := range vehicles {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := do(v)
		if err != nil {
			failed++
			line = "FAILED: " + strings.ReplaceAll(strings.TrimSpace(err.Error()), "\n", "; ")
		}
		fmt.Fprintf(out, "%-12s %s\n", v, line)
		progress(out, i+1, len(vehicles), "vehicles done")
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d vehicles failed; run the same command again to go on with them", failed, len(vehicles))
	}
	return nil
}

func vehicles(n int) string {
	if n == 1 {
		return "1 vehicle"
	}
	return fmt.Sprintf("%d vehicles", n)
}

// history is all of a DID's operations, oldest first, and the cid of the last.
func history(ctx context.Context, c *client.Client, d string) (string, []did.Operation, error) {
	entries, err := c.AuditLog(ctx, d)
	if err != nil {
		return "", nil, fmt.Errorf("read it in the directory: %w", err)
	}
	var head string
	ops := make([]did.Operation, len(entries))
	for i, e := range entries {
		var entry struct {
			CID       string        `json:"cid"`
			Operation did.Operation `json:"operation"`
		}
		if err := json.Unmarshal(e, &entry); err != nil {
			return "", nil, fmt.Errorf("read it in the directory: %w", err)
		}
		head, ops[i] = entry.CID, entry.Operation
	}
	if len(ops) == 0 {
		return "", nil, errors.New("the directory doesn't know it")
	}
	return head, ops, nil
}

// tombstone is the operation that deletes the vehicle whose head is prev. mode is
// control.DeleteModeHard or DeleteModeSoft.
func tombstone(prev, mode string, eraStart *time.Time, now time.Time) *did.UnsignedOperation {
	at := effectiveAfter(eraStart, now)
	return &did.UnsignedOperation{
		Type: did.OpTypeTombstone, RotationKeys: []string{}, VerificationMethods: map[string]string{}, AlsoKnownAs: []string{},
		Services:    map[string]did.Service{control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: mode}},
		EffectiveAt: &at, Prev: &prev,
	}
}

// deletion is a vehicle that can be deleted, before anything is signed.
type deletion struct {
	head   string
	start  *time.Time // of its current era
	signer *fileSigner
	// earlier and protected say whether data from before a sale to this owner goes
	// too, or stays.
	earlier, protected bool
}

var errDeleted = errors.New("it is deleted already")

// planDeletion reads what deleting car would do, and refuses what isn't a vehicle
// or isn't this keystore's to delete.
func planDeletion(ctx context.Context, c *client.Client, car, mode string) (*deletion, error) {
	head, ops, err := history(ctx, c, car)
	if err != nil {
		return nil, err
	}
	state, last := did.ResolveControlState(car, ops), ops[len(ops)-1]
	if last.IsTombstone() {
		if mode == control.DeleteModeHard && !state.HardDeleted {
			return nil, errors.New("it was deleted with its history kept, and that can't be changed any more")
		}
		return nil, errDeleted
	}
	cur := state.Current()
	if cur == nil {
		return nil, errors.New("it is no vehicle: only a DID that another one controls can be deleted here")
	}
	signer, err := loadSigner(ctx, c, car)
	if err != nil {
		return nil, fmt.Errorf("its custody key: %w", err)
	}
	if !slices.Contains(last.RotationKeys, signer.DIDKey()) {
		return nil, fmt.Errorf("the key in %s is no longer its custody key: it was sold, moved or given a new key", keyFilePath(car))
	}
	d := &deletion{head: head, start: cur.Start, signer: signer}
	then := tombstone(head, mode, cur.Start, time.Now())
	after := did.ResolveControlState(car, append(slices.Clone(ops), did.Operation{Type: then.Type, Services: then.Services, EffectiveAt: then.EffectiveAt, Prev: then.Prev}))
	era := uint64(0)
	for _, op := range ops {
		switch op.Type {
		case did.OpTypeTransfer:
			era++
			if after.EraHardDeleted(era - 1) {
				d.earlier = true
			} else {
				d.protected = true
			}
		case did.OpTypeRevokeSince:
			era++
		}
	}
	return d, nil
}

// deleteAll deletes cars for good, after confirm.
func deleteAll(ctx context.Context, c *client.Client, cars []string, mode string, confirm func(question string) bool, out io.Writer) error {
	plans, problems := map[string]*deletion{}, map[string]error{}
	earlier, protected, done := 0, 0, 0
	if len(cars) > 1 {
		fmt.Fprintf(out, "Looking up %s...\n", vehicles(len(cars)))
	}
	for i, car := range cars {
		progress(out, i, len(cars), "looked up")
		p, err := planDeletion(ctx, c, car, mode)
		if err != nil {
			problems[car] = err
			if errors.Is(err, errDeleted) {
				done++
			}
			continue
		}
		plans[car] = p
		if p.earlier {
			earlier++
		}
		if p.protected {
			protected++
		}
	}
	if len(plans) > 0 {
		fmt.Fprintf(out, "This deletes %s from DIMO's directory for good. It can't be undone, and the DIDs can't be used again. All access ends: nobody may send data for them any more.\n", vehicles(len(plans)))
		if mode == control.DeleteModeHard {
			fmt.Fprint(out, `
-erase: all of the data at their nodes goes. A node that keeps some of it finds out from the directory by itself, and
  within seconds           answers no question about these vehicles, yours included
  within 15 minutes        removes their rows, their files and what waits to be stored
  within about 3 days      removes the older data files that held them
  within 11 days           has them in no backup any more
A node that can't reach the directory does this once it can again. What an app has downloaded already isn't reached.
`)
			if earlier > 0 {
				fmt.Fprintf(out, "%s: the owner before you agreed that you may erase what is from before the sale. That goes too.\n", vehicles(earlier))
			}
			if protected > 0 {
				fmt.Fprintf(out, "%s: what is from before a sale to you isn't yours to erase, and stays.\n", vehicles(protected))
			}
		} else {
			fmt.Fprint(out, `
-keep-history: nothing is erased. Their nodes keep the data, and whoever these vehicles were shared with can go on reading what is from before now, as far as their permission reaches. This can't be changed to -erase later.
`)
		}
		fmt.Fprint(out, `What DIMO itself has of these vehicles, in the DIMO app and its APIs, isn't touched by this.
The directory is public and keeps its own history: that these DIDs existed, and which node they used.

`)
		if done > 0 {
			fmt.Fprintf(out, "Deleted already: %s.\n", vehicles(done))
		}
		if n := len(problems) - done; n > 0 {
			fmt.Fprintf(out, "Can't be deleted now: %s. You see below why.\n", vehicles(n))
		}
		what := "Erase what the nodes have of"
		if mode == control.DeleteModeSoft {
			what = "Delete, with the history kept,"
		}
		if !confirm(fmt.Sprintf("%s %s?", what, vehicles(len(plans)))) {
			return errors.New("nothing was changed")
		}
	}
	return eachVehicle(ctx, out, cars, func(car string) (string, error) {
		if err := problems[car]; errors.Is(err, errDeleted) {
			return "deleted already", nil
		} else if err != nil {
			return "", err
		}
		p := plans[car]
		op, err := signOpWith(ctx, p.signer, tombstone(p.head, mode, p.start, time.Now()))
		if err != nil {
			return "", err
		}
		if _, err := c.Submit(ctx, car, op); err != nil {
			return "", err
		}
		if mode == control.DeleteModeHard {
			return "deleted, and its data is being erased", nil
		}
		return "deleted, with its history kept", nil
	})
}

func runDelete(args []string) error {
	fs := flag.NewFlagSet("delete", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "DIMO directory URL")
	list := fs.String("vehicles", "", vehiclesFlag+"; their custody keys must be in the keystore")
	erase := fs.Bool("erase", false, "erase all of their data, at their nodes too")
	keep := fs.Bool("keep-history", false, "erase nothing: whoever they were shared with keeps what is from before now")
	yes := fs.Bool("yes", false, "don't ask before deleting")
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q\n%s", fs.Arg(0), deleteUsage)
	}
	cars, err := vehicleDIDs(*list)
	if err != nil {
		return err
	}
	if *erase == *keep {
		return errors.New("say what happens to the data, with one of -erase and -keep-history: neither can be changed later\n" + deleteUsage)
	}
	mode := control.DeleteModeSoft
	if *erase {
		mode = control.DeleteModeHard
	}
	c := newDirectory(*server)
	return deleteAll(context.Background(), c, cars, mode, asker(*yes), os.Stdout)
}

// parseAbilities reads -abilities: known ones only, as the org host would take a
// misspelt one and it would allow nothing.
func parseAbilities(v string) ([]string, error) {
	var out []string
	for a := range strings.SplitSeq(v, ",") {
		if a = strings.TrimSpace(a); a == "" || slices.Contains(out, a) {
			continue
		}
		known := false
		for _, k := range abilities {
			known = known || k.name == a
		}
		if !known {
			return nil, fmt.Errorf("-abilities: %s is none that can be granted here. These can:\n%s", printable(a), describe(nil))
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("-abilities is required. These can be granted:\n%s", describe(nil))
	}
	slices.Sort(out)
	return out, nil
}

// describe has one line for each of names, or for every ability there is.
func describe(names []string) string {
	var b strings.Builder
	for _, a := range abilities {
		if names == nil || slices.Contains(names, a.name) {
			fmt.Fprintf(&b, "  %-22s %s\n", a.name, a.does)
		}
	}
	return b.String()
}

// shareKey is the record key of what grant allows to over vehicle: one record,
// which a second grant replaces.
func shareKey(to, vehicle string) string {
	return "grant-" + strings.TrimPrefix(to, "did:dimo:") + "-" + strings.TrimPrefix(vehicle, "did:dimo:")
}

// share lets to do what names say over car, and nothing else that an earlier
// grant command let it do.
func (f *fleet) share(ctx context.Context, to, car string, names []string) (string, error) {
	since, err := f.controls(ctx, car)
	if err != nil {
		return "", err
	}
	key := shareKey(to, car)
	old, err := f.granted(ctx, key, since)
	if err != nil {
		return "", err
	}
	before := ""
	if slices.Equal(old, names) {
		return "granted already", nil
	} else if old != nil {
		before = ", in place of " + strings.Join(old, ", ")
	}
	if err := f.delegate(ctx, key, to, car, names); err != nil {
		return "", err
	}
	return fmt.Sprintf("granted%s: at://%s/%s/%s", before, f.Controller, delegation.CollectionDelegation, key), nil
}

func (f *fleet) shareAll(ctx context.Context, to string, cars, names []string, confirm func(question string) bool) error {
	if to == f.Controller {
		return errors.New("-to is the vehicles' controller, which may do everything already")
	}
	if err := resolveController(ctx, f.Directory, to); err != nil {
		return err
	}
	fmt.Fprintf(f.Out, "%s may then do this with each of these vehicles, until you revoke it:\n%s", to, describe(names))
	if slices.ContainsFunc(names, func(a string) bool { return a != relayAbility }) {
		fmt.Fprintln(f.Out, "Reading covers the data that is there already, not only what comes. What it has read, it can keep.")
	}
	fmt.Fprintln(f.Out, "This takes the place of what an earlier dimocli grant lets it do with them.")
	if !confirm(fmt.Sprintf("Grant this over %s?", vehicles(len(cars)))) {
		return errors.New("nothing was changed")
	}
	return eachVehicle(ctx, f.Out, cars, func(car string) (string, error) { return f.share(ctx, to, car, names) })
}

// held is one live record of the controller's.
type held struct {
	key string
	rec *delegation.Record // nil when it can't be read here
	raw []byte
}

// delegations is every live grant of the controller's.
func (f *fleet) delegations(ctx context.Context) ([]held, error) {
	var out []held
	for after := ""; ; {
		var page struct {
			Records []struct {
				RKey      string          `json:"rkey"`
				Record    json.RawMessage `json:"record"`
				Tombstone json.RawMessage `json:"tombstone"`
			} `json:"records"`
		}
		path := "/orgs/" + f.Controller + "/" + delegation.CollectionDelegation
		if err := f.call(ctx, f.OrgHost, http.MethodGet, path, url.Values{"after": {after}}, nil, &page, nil); err != nil {
			return nil, fmt.Errorf("list the grants: %w", err)
		}
		for _, r := range page.Records {
			after = r.RKey
			if len(r.Tombstone) > 0 && string(r.Tombstone) != "null" {
				continue
			}
			h := held{key: r.RKey, raw: r.Record}
			if rec, _, _, err := odrl.Unmarshal(r.Record); err == nil {
				h.rec = rec
			}
			out = append(out, h)
		}
		if len(page.Records) == 0 {
			return out, nil
		}
	}
}

// unshareAll takes back every grant to over each of cars, whichever program made
// it: after it to may do nothing with them that this controller let it do.
func (f *fleet) unshareAll(ctx context.Context, to string, cars []string, confirm func(question string) bool) error {
	all, err := f.delegations(ctx)
	if err != nil {
		return err
	}
	over, wider := map[string][]held{}, 0
	for _, h := range all {
		switch {
		case h.rec == nil:
			if bytes.Contains(h.raw, []byte(to)) {
				wider++
			}
		case h.rec.To != to:
		case h.rec.Covers.Vehicle == "":
			wider++
		default:
			over[h.rec.Covers.Vehicle] = append(over[h.rec.Covers.Vehicle], h)
		}
	}
	fmt.Fprintf(f.Out, "This takes back everything that %s lets %s do with these vehicles. What it has read, it can keep, and access that it has open can last up to 2 hours more.\n", f.Controller, to)
	if wider > 0 {
		fmt.Fprintf(f.Out, "Warning: it also has %d grants that name no single vehicle, such as one over a tag. They stay, and may cover these vehicles.\n", wider)
	}
	if !confirm(fmt.Sprintf("Revoke this over %s?", vehicles(len(cars)))) {
		return errors.New("nothing was changed")
	}
	return eachVehicle(ctx, f.Out, cars, func(car string) (string, error) {
		if len(over[car]) == 0 {
			return "nothing to revoke: it has no grant over this vehicle", nil
		}
		var gone []string
		for _, h := range over[car] {
			err := f.org(ctx, http.MethodDelete, "/orgs/"+f.Controller+"/"+delegation.CollectionDelegation+"/"+h.key, nil, nil)
			if err != nil {
				return "", err
			}
			gone = append(gone, h.rec.Abilities...)
		}
		slices.Sort(gone)
		return "revoked: " + strings.Join(slices.Compact(gone), ", "), nil
	})
}

// runShare is grant and revoke.
func runShare(cmd string, args []string) error {
	usage := grantUsage
	if cmd == "revoke" {
		usage = revokeUsage
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	server := fs.String("server", defaultServer(), "DIMO directory URL")
	dauth := fs.String("dauth", defaultDauth(), "DIMO's dauth base URL")
	orgHost := fs.String("org-host", "", "the controller's org host (default: the one its DID names)")
	controller := fs.String("controller", "", "the DID that controls the vehicles, whose key is in the keystore (default: the only one there)")
	list := fs.String("vehicles", "", vehiclesFlag)
	to := fs.String("to", "", "the DID of the app, relay or person")
	yes := fs.Bool("yes", false, "don't ask first")
	var allow *string
	if cmd == "grant" {
		allow = fs.String("abilities", "", "what it may do, comma-separated, such as telemetry:read,events:read for an app or telemetry:write for a relay")
	}
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	cars, err := vehicleDIDs(*list)
	if err != nil {
		return err
	}
	if !did.IsValidDID(*to) {
		return errors.New("-to must be a DID\n" + usage)
	}
	var names []string
	if allow != nil {
		if names, err = parseAbilities(*allow); err != nil {
			return err
		}
	}
	ctx := context.Background()
	f, err := newFleet(ctx, *server, *dauth, "", *orgHost, *controller, os.Stdout)
	if err != nil {
		return err
	}
	if cmd == "revoke" {
		return f.unshareAll(ctx, *to, cars, asker(*yes))
	}
	return f.shareAll(ctx, *to, cars, names, asker(*yes))
}
