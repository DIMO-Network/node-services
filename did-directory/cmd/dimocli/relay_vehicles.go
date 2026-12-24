package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/ethereum/go-ethereum/common"
	"golang.org/x/crypto/sha3"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/DIMO-Network/node-services/did-directory/pkg/signin"
)

// Where a vehicle's DID document says which node keeps its data.
const (
	StorageServiceID   = "dimo_storage"
	StorageServiceType = "DimoStorageNode"
)

const (
	relayAbility    = "telemetry:write"
	relaySessionApp = "node-relay" // the dex client whose sessions the relay takes
	relayCodeHeader = "X-Dimo-Connect-Code"
)

const relayVehiclesUsage = `usage:
  dimocli relay connect -connect-url <url> -token-ids <file|csv> -owner-key-file <file> [-controller <did>] [-yes]
  dimocli relay status [-controller <did>]
  dimocli relay disconnect -token-ids <file|csv> [-controller <did>]`

// fleet is one controller's vehicles at DIMO's relay.
type fleet struct {
	Controller string
	Relay      string // the relay's API
	OrgHost    string // the controller's
	Directory  *client.Client
	HTTP       *http.Client
	Out        io.Writer

	// Session is the wallet's DIMO session; only connect needs one. SignIn gets a
	// new one, when there is a way to: the relay takes one for an hour.
	Session string
	SignIn  func(ctx context.Context) (string, error)

	signer  *fileSigner
	dpopKey *ecdsa.PrivateKey
	proofs  *dpop.Key
	tokens  map[string]*signin.Client // by audience
	dauth   string
	book    vehicleBook
	grants  []string // the keys of the relay grants there are, once listed
	warned  bool
}

// vehicleBook is what connect did for each NFT, by token id. It is kept beside the
// keys: a run that stopped half-way must find the DID it made, and nothing public
// ties the two.
type vehicleBook map[string]booked

type booked struct {
	DID string `json:"did"`
	// Address is the node address connect published last.
	Address string `json:"address,omitempty"`
}

func vehicleBookPath(controller string) string {
	return filepath.Join(keystoreDir(), strings.TrimPrefix(controller, "did:dimo:")+".vehicles.json")
}

func loadVehicleBook(controller string) (vehicleBook, error) {
	b, err := os.ReadFile(vehicleBookPath(controller))
	if errors.Is(err, os.ErrNotExist) {
		return vehicleBook{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := vehicleBook{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", vehicleBookPath(controller), err)
	}
	return out, nil
}

func (b vehicleBook) save(controller string) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return replaceSecretFile(vehicleBookPath(controller), data)
}

// numbers are b's token ids in order.
func (b vehicleBook) numbers() []string {
	return slices.SortedFunc(maps.Keys(b), func(x, y string) int { return cmp.Or(cmp.Compare(len(x), len(y)), cmp.Compare(x, y)) })
}

func newFleet(ctx context.Context, server, dauth, relay, orgHost, controller string, out io.Writer) (*fleet, error) {
	if controller == "" {
		var err error
		if controller, err = onlyController(); err != nil {
			return nil, err
		}
	}
	if !did.IsValidDID(controller) {
		return nil, fmt.Errorf("invalid -controller: %s", controller)
	}
	signer, err := loadSigner(controller)
	if err != nil {
		return nil, fmt.Errorf("the key of %s: %w", controller, err)
	}
	if orgHost == "" {
		if orgHost, err = orgHostOf(ctx, server, controller); err != nil {
			return nil, err
		}
	}
	book, err := loadVehicleBook(controller)
	if err != nil {
		return nil, err
	}
	key := signer.key
	if key == nil { // a secp256k1 root: its tokens are bound to a P-256 key beside it
		key, err = LoadDPoPKey(controller)
		if errors.Is(err, os.ErrNotExist) {
			if key, _, err = newKey(); err == nil {
				err = SaveDPoPKey(controller, key)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("DPoP key: %w", err)
		}
	}
	proofs, err := dpop.NewKey(key)
	if err != nil {
		return nil, err
	}
	c := client.New(server)
	c.SetVerbose(isVerbose())
	return &fleet{
		Controller: controller, Relay: strings.TrimRight(relay, "/"), OrgHost: strings.TrimRight(orgHost, "/"), Directory: c,
		HTTP: &http.Client{Timeout: 90 * time.Second}, Out: out,
		signer: signer, dpopKey: key, proofs: proofs, tokens: map[string]*signin.Client{}, dauth: strings.TrimRight(dauth, "/"), book: book,
	}, nil
}

// onlyController is the one DID in the keystore that could control vehicles.
func onlyController() (string, error) {
	files, err := filepath.Glob(filepath.Join(keystoreDir(), "*.json"))
	if err != nil {
		return "", err
	}
	var found []string
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		if strings.Contains(name, ".") { // an opening, a DPoP key...
			continue
		}
		if _, err := os.Stat(openingFilePath("did:dimo:" + name)); err == nil {
			continue // itself a controlled asset
		}
		found = append(found, "did:dimo:"+name)
	}
	if len(found) != 1 {
		return "", fmt.Errorf("say which DID controls the vehicles with -controller: %s holds %d that could", keystoreDir(), len(found))
	}
	return found[0], nil
}

// refusal is a service's answer that it did not do what was asked.
type refusal struct {
	Status  int
	Code    string
	Message string
}

func (r *refusal) Error() string {
	if r.Code == "" {
		return fmt.Sprintf("%d: %s", r.Status, r.Message)
	}
	return fmt.Sprintf("%s (%s)", r.Message, r.Code)
}

const (
	maxAnswer = 8 << 20
	maxTries  = 5
)

// call sends one request to base as the controller, and reads its answer into
// out. A 429 or a 503 is waited out, up to a minute, a few times.
func (f *fleet) call(ctx context.Context, base, method, path string, query url.Values, body, out any, headers map[string]string) error {
	tc := f.tokens[base]
	if tc == nil {
		tc = &signin.Client{Request: signin.Request{Dauth: f.dauth, DID: f.Controller, Signer: f.signer.Sign, DPoPKey: f.dpopKey, Audience: []string{base}, Scope: "read write", HTTP: f.HTTP}}
		f.tokens[base] = tc
	}
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = b
	}
	for try := 1; ; try++ {
		tok, err := tc.Token(ctx)
		if err != nil {
			return fmt.Errorf("sign in for %s: %w", base, err)
		}
		// A proof is good for one request, so each try has its own.
		proof, err := f.proofs.Proof(method, base+path, tok, time.Now())
		if err != nil {
			return err
		}
		target := base + path
		if len(query) > 0 { // a proof names the path only
			target += "?" + query.Encode()
		}
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", dpop.TokenType+" "+tok)
		req.Header.Set(dpop.HeaderName, proof)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := f.HTTP.Do(req)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		if resp.StatusCode/100 == 2 {
			if resp.StatusCode == http.StatusAccepted {
				return &refusal{Status: resp.StatusCode, Message: "the write waits for a second approval at the org host; approve it, then run this again"}
			}
			if out == nil {
				return nil
			}
			return json.Unmarshal(data, out)
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) && try < maxTries {
			seconds, _ := strconv.ParseUint(resp.Header.Get("Retry-After"), 10, 16)
			if err := retryWait(ctx, min(time.Minute, max(time.Second, time.Duration(seconds)*time.Second))); err != nil {
				return err
			}
			continue
		}
		var r struct{ Error, Code, Message string }
		if json.Unmarshal(data, &r) != nil || r.Error == "" {
			return &refusal{Status: resp.StatusCode, Message: printable(strings.TrimSpace(string(data)))}
		}
		// The relay answers {error: code, message}, the org host {error: text, code}.
		if r.Message == "" {
			r.Message, r.Error = r.Error, r.Code
		}
		return &refusal{Status: resp.StatusCode, Code: printable(r.Error), Message: printable(r.Message)}
	}
}

// printable cuts and escapes what a service answered, for a terminal.
func printable(s string) string {
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	q := strconv.QuoteToASCII(s)
	return q[1 : len(q)-1]
}

func (f *fleet) org(ctx context.Context, method, path string, body, out any) error {
	return f.call(ctx, f.OrgHost, method, path, nil, body, out, nil)
}

func (f *fleet) ask(ctx context.Context, method, path string, body, out any, session bool) error {
	var h map[string]string
	if session {
		h = map[string]string{"X-Dimo-Session": f.Session}
	}
	return f.call(ctx, f.Relay, method, path, nil, body, out, h)
}

// connected is a vehicle as the relay lists it.
type connected struct {
	TokenID    uint64     `json:"tokenId"`
	VehicleDID string     `json:"vehicleDid"`
	NodeID     string     `json:"nodeId"`
	Hostname   string     `json:"hostname"`
	RelayDID   string     `json:"relayDid"`
	State      string     `json:"state"`
	Reason     string     `json:"reason"`
	LastSentAt *time.Time `json:"lastSentAt"`
	Address    string     `json:"address"`
}

func (f *fleet) list(ctx context.Context) (map[string]connected, []connected, error) {
	var all []connected
	if err := f.ask(ctx, http.MethodGet, "/v1/vehicles", nil, &all, false); err != nil {
		return nil, nil, fmt.Errorf("list the connected vehicles: %w", err)
	}
	by := make(map[string]connected, len(all))
	for _, v := range all {
		by[strconv.FormatUint(v.TokenID, 10)] = v
	}
	return by, all, nil
}

// plainHostname keeps out whatever would mean something else on a terminal or in
// a DID document.
var plainHostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

// target is the node a connect link names, as the relay knows it.
type target struct {
	NodeID   string `json:"nodeId"`
	Hostname string `json:"hostname"`
	RelayDID string `json:"relayDid"`
	Address  string `json:"address"`
	code     string
}

// target reads the connect link. The link's own host is never contacted. The code
// is a secret and stands in the link's fragment, which a browser sends to nobody.
func (f *fleet) target(ctx context.Context, link string) (*target, error) {
	u, err := url.Parse(link)
	if err == nil && u.Query().Has("code") {
		return nil, errors.New("this connect link is an old one, with its code where web servers can read and log it: whoever opened it has shown the code to one. Get a new link from the node's page in the DIMO console")
	}
	var in url.Values
	if err == nil {
		in, err = url.ParseQuery(u.EscapedFragment())
	}
	id, code := in.Get("node"), in.Get("code")
	if err != nil || id == "" || code == "" {
		return nil, errors.New("-connect-url is not a connect link: copy the whole link from the node's page, in quotes, with what follows the #")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.Relay+"/v1/nodes/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(relayCodeHeader, code) // a secret: an address would be logged on the way
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ask the relay about the node: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("this connect link is not valid any more, or never was: copy the current one from the node's page")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ask the relay about the node: status %d", resp.StatusCode)
	}
	t := &target{code: code}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(t); err != nil {
		return nil, fmt.Errorf("ask the relay about the node: %w", err)
	}
	if t.NodeID != id || t.Address != "https://"+t.Hostname || !did.IsValidDID(t.RelayDID) || !plainHostname.MatchString(t.Hostname) {
		return nil, errors.New("the relay's answer about the node makes no sense")
	}
	return t, nil
}

// grantKey is the record key of the grant to relay over vehicle: always the same,
// so that running again finds it.
func grantKey(relay, vehicle string) string {
	return "relay-" + strings.TrimPrefix(relay, "did:dimo:") + "-" + strings.TrimPrefix(vehicle, "did:dimo:")
}

// record reads one of the controller's live records; false when there is none.
func (f *fleet) record(ctx context.Context, collection, key string, out any) (bool, error) {
	var r struct {
		Record json.RawMessage `json:"record"`
	}
	err := f.org(ctx, http.MethodGet, "/orgs/"+f.Controller+"/"+collection+"/"+key, nil, &r)
	var no *refusal
	if errors.As(err, &no) && (no.Status == http.StatusNotFound || no.Status == http.StatusGone) { // gone: revoked
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(r.Record, out)
}

func (f *fleet) write(ctx context.Context, collection, key string, body any) error {
	return f.org(ctx, http.MethodPut, "/orgs/"+f.Controller+"/"+collection+"/"+key, body, nil)
}

// vehicle finds token's DID, or makes one, and makes sure the org host knows who
// controls it, and since when (controls).
func (f *fleet) vehicle(ctx context.Context, token string, now connected) (string, *time.Time, error) {
	car := f.book[token].DID
	for _, known := range []*string{&car, &now.VehicleDID} {
		if *known == "" {
			continue
		}
		gone, err := f.deleted(ctx, *known)
		if err != nil {
			return "", nil, err
		}
		if gone { // the vehicle starts again, under a DID of its own
			*known = ""
		}
	}
	if car == "" && now.VehicleDID != "" {
		// Connected from another machine, or in another way: ours to go on with
		// only if its key is here.
		if _, err := loadSigner(now.VehicleDID); err != nil {
			return "", nil, fmt.Errorf("it is connected as %s, whose key is not in %s", now.VehicleDID, keystoreDir())
		}
		car = now.VehicleDID
	}
	if car == "" {
		if !f.warned {
			f.warned = true
			fmt.Fprintf(f.Out, "Each vehicle gets a DID of its own. Its custody key is stored in %s, and nowhere else.\nBack that directory up: without the key the vehicle's DID can't be sold with the vehicle, or deleted.\n\n", keystoreDir())
		}
		signer, err := newFileSignerNew()
		if err != nil {
			return "", nil, err
		}
		car, err = executeCreate(ctx, f.Directory, createOptions{Services: map[string]did.Service{}, Controller: f.Controller}, signer, io.Discard)
		if err != nil {
			return "", nil, fmt.Errorf("make its DID: %w", err)
		}
		if _, err := loadSigner(car); err != nil {
			return "", nil, fmt.Errorf("the key of %s was not stored: %w", car, err)
		}
	}
	if f.book[token].DID != car {
		if err := f.note(token, booked{DID: car}); err != nil {
			return "", nil, err
		}
	}
	since, err := f.controls(ctx, car)
	if errors.Is(err, errNotOurs) {
		// A lost opening looks the same as a DID that went with a sale, so whether
		// the vehicle starts again under a new one is for the person to say.
		err = fmt.Errorf("%w. If its DID was sold with the vehicle, run disconnect for it, whatever that answers, take %s out of %s, and connect again: the vehicle gets a new DID", err, token, vehicleBookPath(f.Controller))
	}
	return car, since, err
}

var errNotOurs = errors.New("doesn't control it now")

// deleted says whether car's DID is deactivated, which is for good.
func (f *fleet) deleted(ctx context.Context, car string) (bool, error) {
	_, op, err := getLatestCIDAndOp(ctx, f.Directory, car)
	return err == nil && op.IsTombstone(), err
}

// controls makes sure that the controller controls car now, and that its org host
// knows: a grant over car counts for nothing otherwise. It returns the start of car's
// era, nil for the first.
//
// The org host's record is of an earlier era after revoke-since, and when a car was
// sold and bought back. The opening of the new one is in the keystore then.
func (f *fleet) controls(ctx context.Context, car string) (*time.Time, error) {
	_, ops, err := history(ctx, f.Directory, car)
	if err != nil {
		return nil, err
	}
	if ops[len(ops)-1].IsTombstone() {
		return nil, errDeleted
	}
	era := did.ResolveControlState(car, ops).Current()
	if era == nil {
		return nil, errors.New("it is no vehicle: no other DID controls it")
	}
	opens := func(o *control.Opening) bool {
		return o != nil && o.Controller == f.Controller && control.Verify(era.Commitment, *o) == nil
	}
	var opening *control.Opening
	recorded, err := f.record(ctx, delegation.CollectionVehicleControl, car, &opening)
	if err != nil {
		return nil, fmt.Errorf("read its control record: %w", err)
	}
	if recorded && opens(opening) {
		return era.Start, nil
	}
	opening, err = LoadOpening(car)
	if err != nil && (!recorded || !errors.Is(err, os.ErrNotExist)) {
		return nil, fmt.Errorf("its control opening: %w", err)
	}
	if !opens(opening) {
		return nil, fmt.Errorf("%s %w, or the opening of its present era isn't in %s", f.Controller, errNotOurs, keystoreDir())
	}
	if err := f.write(ctx, delegation.CollectionVehicleControl, car, opening); err != nil {
		return nil, fmt.Errorf("write its control record: %w", err)
	}
	return era.Start, nil
}

// granted reads the grant under key: what it lets its recipient do, nil when there is
// none to go by. One from before since, the start of the vehicle's era, is none: what
// was granted in the time that revoke-since names is void for good.
func (f *fleet) granted(ctx context.Context, key string, since *time.Time) ([]string, error) {
	var have json.RawMessage
	ok, err := f.record(ctx, delegation.CollectionDelegation, key, &have)
	if err != nil {
		return nil, fmt.Errorf("read the grant: %w", err)
	}
	if !ok {
		return nil, nil
	}
	// One that can't be read is replaced as well.
	if rec, _, _, err := odrl.Unmarshal(have); err == nil && (since == nil || !rec.CreatedAt.Before(*since)) {
		return slices.Sorted(slices.Values(rec.Abilities)), nil
	}
	return nil, nil
}

// note writes down what is known of token's vehicle, beside what another run noted
// of others meanwhile.
func (f *fleet) note(token string, b booked) error {
	book, err := loadVehicleBook(f.Controller)
	if err != nil {
		return err
	}
	book[token] = b
	f.book = book
	return book.save(f.Controller)
}

// grant lets relay send car's data, unless it may already. since is the start of car's
// era.
func (f *fleet) grant(ctx context.Context, relay, car string, since *time.Time) error {
	key := grantKey(relay, car)
	have, err := f.granted(ctx, key, since)
	if err != nil || slices.Contains(have, relayAbility) {
		return err
	}
	return f.delegate(ctx, key, relay, car, []string{relayAbility})
}

// delegate writes, under key, that to may do what names say over car.
func (f *fleet) delegate(ctx context.Context, key, to, car string, names []string) error {
	// A second back, so that a clock a little ahead of the org host's doesn't make
	// the grant one for later.
	now := time.Now().Add(-time.Second).UTC().Truncate(time.Second)
	body, err := odrl.Marshal(&delegation.Record{
		Type: delegation.TypeDelegation, From: f.Controller, To: to, Covers: delegation.Covers{Vehicle: car}, Abilities: names,
		Validity: delegation.Window{From: &now}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: now,
	}, "")
	if err != nil {
		return err
	}
	if err := f.write(ctx, delegation.CollectionDelegation, key, json.RawMessage(body)); err != nil {
		return fmt.Errorf("write the grant: %w", err)
	}
	return nil
}

// publish makes car's document name address as its node, or, with address "",
// takes the address only away. A document that is so already is left alone.
func (f *fleet) publish(ctx context.Context, car, address, only string) error {
	prev, current, err := getLatestCIDAndOp(ctx, f.Directory, car)
	if err != nil {
		return err
	}
	have, ok := current.Services[StorageServiceID]
	want := did.Service{Type: StorageServiceType, Endpoint: address}
	if (address != "" && ok && have == want) || (address == "" && (!ok || have.Endpoint != only)) {
		return nil
	}
	signer, err := loadSigner(car)
	if err != nil {
		return fmt.Errorf("its custody key: %w", err)
	}
	plan, err := buildUpdate(current, prev, updateOptions{})
	if err != nil {
		return err
	}
	plan.Op.Services = withoutPriorEra(plan.Op.Services)
	if plan.Op.Services == nil {
		plan.Op.Services = map[string]did.Service{}
	}
	if address != "" {
		plan.Op.Services[StorageServiceID] = want
	} else {
		delete(plan.Op.Services, StorageServiceID)
	}
	op, err := signOpWith(ctx, signer, plan.Op)
	if err != nil {
		return err
	}
	_, err = f.Directory.Submit(ctx, car, op)
	return err
}

// connect connects one vehicle: the grant, the link, and only then the address,
// which is public.
func (f *fleet) connect(ctx context.Context, t *target, token string, now connected) (string, error) {
	car, since, err := f.vehicle(ctx, token, now)
	if err != nil {
		return "", err
	}
	if err := f.grant(ctx, t.RelayDID, car, since); err != nil {
		return "", err
	}
	put := map[string]string{"nodeId": t.NodeID, "code": t.code, "vehicleDid": car}
	var got connected
	signedIn := false
	for try := 1; ; try++ {
		err = f.ask(ctx, http.MethodPut, "/v1/vehicles/"+token, put, &got, true)
		var no *refusal
		if errors.As(err, &no) && no.Code == "sign-in-again" && f.SignIn != nil && !signedIn {
			signedIn = true
			if f.Session, err = f.SignIn(ctx); err != nil {
				return "", err
			}
			continue
		}
		// The org host may not have seen the new DID yet.
		if errors.As(err, &no) && no.Code == "no-grant" && try < maxTries {
			if err := retryWait(ctx, 2*time.Second); err != nil {
				return "", err
			}
			continue
		}
		break
	}
	if err != nil {
		return "", fmt.Errorf("the relay: %w", err)
	}
	if got.Address != t.Address {
		return "", errors.New("the relay answered with another address than before; nothing was published")
	}
	// Noted first: whatever is published, disconnect must know it as ours.
	if err := f.note(token, booked{DID: car, Address: t.Address}); err != nil {
		return "", err
	}
	if err := f.publish(ctx, car, t.Address, ""); err != nil {
		return "", fmt.Errorf("it is connected, but its address could not be published: %w", err)
	}
	return car, nil
}

// disconnect undoes connect, link first. A step that fails doesn't stop the
// next: each one alone stops new data.
func (f *fleet) disconnect(ctx context.Context, token string, now connected) error {
	var errs []error
	err := f.ask(ctx, http.MethodDelete, "/v1/vehicles/"+token, nil, nil, false)
	var no *refusal
	if err != nil && (!errors.As(err, &no) || no.Status != http.StatusNotFound) {
		errs = append(errs, fmt.Errorf("the link is still there: %w", err))
	}
	car := now.VehicleDID
	if car == "" {
		car = f.book[token].DID
	}
	if car == "" {
		return errors.Join(append(errs, errors.New("not connected, and no DID of it is known here"))...)
	}
	// Only the address of the node it was connected to: another one was published
	// for a reason this command doesn't know.
	only := f.book[token].Address
	if now.Hostname != "" {
		only = "https://" + now.Hostname
	}
	if only != "" {
		if err := f.publish(ctx, car, "", only); err != nil {
			errs = append(errs, fmt.Errorf("the address is still published: %w", err))
		}
	}
	if err := f.revoke(ctx, car, now.RelayDID); err != nil {
		errs = append(errs, fmt.Errorf("the grant is still there: %w", err))
	}
	return errors.Join(errs...)
}

// revoke takes back what connect granted over car: to relay, or, when the relay
// no longer lists the vehicle, to whichever relay it was.
func (f *fleet) revoke(ctx context.Context, car, relay string) error {
	var keys []string
	if relay != "" {
		keys = []string{grantKey(relay, car)}
	} else {
		var err error
		if keys, err = f.grantsOver(ctx, car); err != nil {
			return err
		}
	}
	for _, key := range keys {
		var have json.RawMessage
		ok, err := f.record(ctx, delegation.CollectionDelegation, key, &have)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := f.org(ctx, http.MethodDelete, "/orgs/"+f.Controller+"/"+delegation.CollectionDelegation+"/"+key, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// grantsOver is the keys of the grants connect made over car, to any relay. They
// are listed once a run.
func (f *fleet) grantsOver(ctx context.Context, car string) ([]string, error) {
	if f.grants == nil {
		f.grants = []string{}
		for after := ""; ; {
			var page struct {
				Records []struct {
					RKey string `json:"rkey"`
				} `json:"records"`
			}
			path := "/orgs/" + f.Controller + "/" + delegation.CollectionDelegation
			if err := f.call(ctx, f.OrgHost, http.MethodGet, path, url.Values{"after": {after}}, nil, &page, nil); err != nil {
				f.grants = nil
				return nil, fmt.Errorf("list the grants: %w", err)
			}
			for _, r := range page.Records {
				if strings.HasPrefix(r.RKey, "relay-") {
					f.grants = append(f.grants, r.RKey)
				}
				after = r.RKey
			}
			if len(page.Records) == 0 {
				break
			}
		}
	}
	var out []string
	for _, key := range f.grants {
		if strings.HasSuffix(key, "-"+strings.TrimPrefix(car, "did:dimo:")) {
			out = append(out, key)
		}
	}
	return out, nil
}

func (f *fleet) connectAll(ctx context.Context, link string, tokens []string, confirm func(question string) bool) error {
	t, err := f.target(ctx, link)
	if err != nil {
		return err
	}
	fmt.Fprintf(f.Out, "This makes public that these vehicles use %s. The directory keeps the record after you disconnect.\n", t.Hostname)
	if !confirm(fmt.Sprintf("Connect %d vehicles?", len(tokens))) {
		return errors.New("nothing was changed")
	}
	have, _, err := f.list(ctx)
	if err != nil {
		return err
	}
	return eachVehicle(ctx, f.Out, tokens, func(token string) (string, error) {
		car, err := f.connect(ctx, t, token, have[token])
		return "connected to " + t.Hostname + " as " + car, err
	})
}

func (f *fleet) disconnectAll(ctx context.Context, tokens []string) error {
	have, _, err := f.list(ctx)
	if err != nil {
		// The links can't be read, and the other two steps don't need them.
		fmt.Fprintf(f.Out, "Warning: %v\n", err)
	}
	return eachVehicle(ctx, f.Out, tokens, func(token string) (string, error) {
		return "disconnected", f.disconnect(ctx, token, have[token])
	})
}

func (f *fleet) status(ctx context.Context) error {
	_, all, err := f.list(ctx)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		fmt.Fprintln(f.Out, "No vehicles are connected.")
		return nil
	}
	for _, v := range all {
		state := v.State
		if v.Reason != "" {
			state += " (" + v.Reason + ")"
		}
		sent := "never sent"
		if v.LastSentAt != nil {
			sent = "last sent " + v.LastSentAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(f.Out, "%-12d %-28s %-30s %s\n", v.TokenID, state, v.Hostname, sent)
	}
	return nil
}

var idList = regexp.MustCompile(`^[0-9 ]+(,[0-9 ]+)+$`)

// tokenIDs reads -token-ids: a file, or the ids themselves, comma-separated. A
// file has one vehicle a line, its id in the first column; a first line that is
// no number is a heading.
func tokenIDs(v string) ([]string, error) {
	if v == "" {
		return nil, errors.New("-token-ids is required")
	}
	var fields []string
	if idList.MatchString(v) { // as a file name it could be too long to even ask for
		fields = strings.Split(v, ",")
	} else if b, err := os.ReadFile(v); err == nil {
		r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(b, []byte("\ufeff"))))
		r.FieldsPerRecord, r.Comment, r.TrimLeadingSpace = -1, '#', true
		rows, err := r.ReadAll()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", v, err)
		}
		for i, row := range rows {
			if _, err := strconv.ParseUint(strings.TrimSpace(row[0]), 10, 64); err != nil && i == 0 {
				continue
			}
			fields = append(fields, row[0])
		}
	} else if !errors.Is(err, os.ErrNotExist) || strings.ContainsAny(v, "./") {
		return nil, err
	} else {
		fields = strings.Split(v, ",")
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range fields {
		f = strings.TrimSpace(f)
		n, err := strconv.ParseUint(f, 10, 63)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("-token-ids: %q is not a vehicle's token id", f)
		}
		id := strconv.FormatUint(n, 10)
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("-token-ids: no token ids")
	}
	return out, nil
}

func keccak(b ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, p := range b {
		h.Write(p)
	}
	return h.Sum(nil)
}

// personalHash is what a wallet signs for a text (EIP-191).
func personalHash(text string) []byte {
	return keccak([]byte("\x19Ethereum Signed Message:\n"+strconv.Itoa(len(text))), []byte(text))
}

func walletAddress(pub *secp256k1.PublicKey) string {
	return common.BytesToAddress(keccak(pub.SerializeUncompressed()[1:])[12:]).Hex()
}

// walletSession signs in to DIMO as the wallet whose key is in path, for the
// relay's own client. The session names controller, so that the relay takes it
// from that DID only: whoever steals it can connect nothing with it.
func walletSession(ctx context.Context, hc *http.Client, auth, domain, path, controller string) (string, error) {
	b, err := readSecretFile(path)
	if err != nil {
		return "", fmt.Errorf("-owner-key-file: %w", err)
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(string(b)), "0x"))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("-owner-key-file: %s is not a private key in hex", path)
	}
	key := secp256k1.PrivKeyFromBytes(raw)
	post := func(step string, form url.Values, out any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(auth, "/")+"/auth/web3/"+step, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s: status %d: %s", step, resp.StatusCode, printable(strings.TrimSpace(string(data))))
		}
		return json.Unmarshal(data, out)
	}
	address := walletAddress(key.PubKey())
	var ch struct{ State, Challenge string }
	if err := post("generate_challenge", url.Values{"client_id": {relaySessionApp}, "domain": {domain}, "scope": {"openid email"}, "response_type": {"code"}, "address": {address}, "nonce": {controller}}, &ch); err != nil {
		return "", fmt.Errorf("sign in to DIMO: %w", err)
	}
	if ch.Challenge == "" || ch.State == "" {
		return "", errors.New("sign in to DIMO: no challenge")
	}
	// SignCompact puts the recovery byte, already 27 or 28, first; wallets last.
	compact := k1ecdsa.SignCompact(key, personalHash(ch.Challenge), false)
	sig := append(compact[1:], compact[0])
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := post("submit_challenge", url.Values{"client_id": {relaySessionApp}, "domain": {domain}, "grant_type": {"authorization_code"}, "state": {ch.State}, "signature": {"0x" + hex.EncodeToString(sig)}}, &tok); err != nil {
		return "", fmt.Errorf("sign in to DIMO: %w", err)
	}
	if tok.AccessToken == "" {
		return "", errors.New("sign in to DIMO: no session")
	}
	return tok.AccessToken, nil
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// runRelayVehicles is relay connect, status and disconnect.
func runRelayVehicles(cmd string, args []string) error {
	fs := flag.NewFlagSet("relay "+cmd, flag.ExitOnError)
	server := fs.String("server", defaultServer(), "DIMO directory URL")
	dauth := fs.String("dauth", defaultDauth(), "DIMO's dauth base URL")
	relay := fs.String("relay", envOr("NODE_RELAY_URL", "https://node-relay.dimo.xyz"), "the relay's URL")
	orgHost := fs.String("org-host", "", "the controller's org host (default: the one its DID names)")
	controller := fs.String("controller", "", "the DID that controls the vehicles, whose key is in the keystore (default: the only one there)")
	var tokens, link, ownerKey, session, auth, domain *string
	var yes *bool
	if cmd != "status" {
		tokens = fs.String("token-ids", "", "the vehicles' NFT token ids: a file with one a line (or a CSV with them in the first column), or a comma-separated list")
	}
	if cmd == "connect" {
		link = fs.String("connect-url", "", "the connect link from the node's page")
		ownerKey = fs.String("owner-key-file", "", "file with the hex private key of the wallet that owns the vehicles' NFTs")
		session = fs.String("session-file", "", "file with a DIMO session for the client node-relay, of the last hour and asked for with -controller as its nonce, for an owner with a DIMO account, in place of -owner-key-file")
		auth = fs.String("auth", envOr("DIMO_AUTH_URL", "https://auth.dimo.zone"), "DIMO's sign-in, for -owner-key-file")
		domain = fs.String("auth-domain", envOr("DIMO_AUTH_DOMAIN", "https://login.dimo.org"), "the registered address of the client node-relay, for -owner-key-file")
		yes = fs.Bool("yes", false, "don't ask before making the connection public")
	}
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q\n%s", fs.Arg(0), relayVehiclesUsage)
	}
	ctx := context.Background()
	var ids []string
	if tokens != nil {
		var err error
		if ids, err = tokenIDs(*tokens); err != nil {
			return err
		}
	}
	if cmd == "connect" {
		if *link == "" {
			return errors.New("-connect-url is required\n" + relayVehiclesUsage)
		}
		if (*ownerKey == "") == (*session == "") {
			return errors.New("the NFTs' owner has to sign in: give -owner-key-file or -session-file, and not both")
		}
	}
	f, err := newFleet(ctx, *server, *dauth, *relay, *orgHost, *controller, os.Stdout)
	if err != nil {
		return err
	}
	switch cmd {
	case "status":
		return f.status(ctx)
	case "disconnect":
		return f.disconnectAll(ctx, ids)
	}
	if *session != "" {
		b, err := readSecretFile(*session)
		if err != nil {
			return fmt.Errorf("-session-file: %w", err)
		}
		f.Session = strings.TrimSpace(string(b))
	} else {
		f.SignIn = func(ctx context.Context) (string, error) {
			return walletSession(ctx, f.HTTP, *auth, *domain, *ownerKey, f.Controller)
		}
		if f.Session, err = f.SignIn(ctx); err != nil {
			return err
		}
	}
	return f.connectAll(ctx, *link, ids, asker(*yes))
}
