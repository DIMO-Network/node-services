package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
)

// registryView is what a command that signs knows of the registry: its network, its
// sunset, and the logs of the DIDs that an operation is about, each read once, when it
// is first asked for.
//
// It is as much of a store as handlers.Validator reads. So the registry's own rules
// judge an operation here, before anybody signs it.
type registryView struct {
	store.Store                // nil: the Validator calls no method but those below
	c           *client.Client // nil when the registry is not asked (--offline-head)
	network     string
	sunset      sunset
	logs        map[string][]store.OperationRecord
	partial     bool // the log is not whole: it has no genesis, so not the DID nor the eras
	// of is the car whose controller's log is being read (controllerLog).
	of string
}

// viewRegistry asks c's directory for the network and the sunset.
func viewRegistry(ctx context.Context, c *client.Client) (*registryView, error) {
	network, err := c.Network(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the directory's network: %w", signui.Outside(err))
	}
	s, err := readSunset(ctx, c)
	if err != nil {
		return nil, err
	}
	return &registryView{c: c, network: network, sunset: s, logs: map[string][]store.OperationRecord{}}, nil
}

// errNotAsked is an answer that only the registry has.
var errNotAsked = errors.New("the registry is not asked with --offline-head")

// log returns the operations of d, none if the registry holds no such DID.
func (r *registryView) log(ctx context.Context, d string) ([]store.OperationRecord, error) {
	if log, ok := r.logs[d]; ok {
		return log, nil
	}
	if r.c == nil {
		return nil, errNotAsked
	}
	log, err := fetchLog(ctx, r.c, d)
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		return nil, err
	}
	if err := r.verify(ctx, d, log); err != nil {
		return nil, err
	}
	r.logs[d] = log
	return log, nil
}

// verify runs the rules that a mirror runs on every operation of d's log, the signatures
// among them, each at the time and with the sunset that its line gives. So a directory
// can't show an operation that nobody with a say has signed. It can still leave out the
// last ones.
func (r *registryView) verify(ctx context.Context, d string, log []store.OperationRecord) error {
	past := &registryView{network: r.network, logs: map[string][]store.OperationRecord{}}
	rules := handlers.NewValidator(past, r.network, anyLength)
	for i := range log {
		op := &log[i].Operation
		past.logs[d] = log[:i]
		if c := op.ControlReveal; c != nil && i > 0 && log[i-1].Operation.IsControlled() && did.CanExist(c.Controller) {
			// It was signed by the keys that the controller had then.
			whole, err := r.controllerLog(ctx, d, c.Controller)
			if err != nil {
				return err
			}
			then := slices.IndexFunc(whole, func(rec store.OperationRecord) bool { return rec.CID == c.ControllerHead })
			past.logs[c.Controller] = whole[:then+1]
		}
		var sunset *time.Time
		if s := log[i].PQSunset; s != nil {
			at, err := time.Parse("2006-01-02T15:04:05Z", *s)
			if err != nil {
				return fmt.Errorf("operation %d of %s: its sunset: %w", i+1, d, signui.Outside(err))
			}
			sunset = &at
		}
		if _, err := rules.CheckReplay(ctx, d, op, log[i].CreatedAt, sunset); err != nil {
			text := err.Error()
			if rej, ok := handlers.IsRejection(err); ok {
				text = fmt.Sprint(rej.Body["error"])
			}
			return explained{fmt.Sprintf("the directory's log of %s is not one that a registry has made. Operation %d breaks its rules:\n%s",
				d, i+1, signui.Line(text)), err}
		}
	}
	return nil
}

// controllerLog is the log of the controller that an operation of the car reveals. A
// controller is no car, so none of its operations reveals another one, and reading one
// log leads to one more at the most.
func (r *registryView) controllerLog(ctx context.Context, car, d string) ([]store.OperationRecord, error) {
	if r.of != "" {
		return nil, fmt.Errorf("the directory's log of %s says that a car controls it, which no registry takes", r.of)
	}
	r.of = car
	defer func() { r.of = "" }()
	return r.log(ctx, d)
}

// fetchLog reads the log of d and checks what makes it d's: the first operation hashes
// to the DID, and each one names the hash of the one before. An operation that is shown
// as following the last one, and whose prev is that hash, can then follow no other,
// whatever the directory or whoever answers in its place has made up.
//
// That is not enough for a car's controller, to whose log nothing that is signed here is
// bound. So whether each operation was signed by a key that could is for verify to say.
func fetchLog(ctx context.Context, c *client.Client, d string) ([]store.OperationRecord, error) {
	raw, err := c.AuditLog(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("reading the log of %s: %w", d, signui.Outside(err))
	}
	log := make([]store.OperationRecord, 0, len(raw))
	for i, text := range raw {
		line, err := did.DecodeLine(text)
		if err == nil && line.Op == nil {
			err = errors.New("it is a registry entry")
		}
		if err != nil {
			return nil, fmt.Errorf("operation %d of %s is not one this dimocli can read: %w", i+1, d, signui.Outside(err))
		}
		op := &line.Op.Operation
		cid, err := did.ComputeCID(op)
		if err != nil {
			return nil, fmt.Errorf("operation %d of %s: %w", i+1, d, signui.Outside(err))
		}
		if i == 0 {
			if of, err := did.DeriveFromGenesis(op); err != nil || of != d {
				return nil, fmt.Errorf("the directory answered for %s with the log of another DID", d)
			}
		} else if op.Prev == nil || *op.Prev != log[i-1].CID {
			return nil, fmt.Errorf("the directory's log of %s has a gap: operation %d does not follow the one before", d, i+1)
		}
		rec := store.OperationRecord{DID: d, CID: cid, Operation: *op, Seq: line.Op.Seq, PQSunset: line.Op.PQSunset}
		if rec.CreatedAt, err = did.ParseCreatedAt(line.Op.CreatedAt); err != nil {
			return nil, fmt.Errorf("operation %d of %s: %w", i+1, d, signui.Outside(err))
		}
		log = append(log, rec)
	}
	if len(log) == 0 {
		return nil, fmt.Errorf("the directory has an empty log for %s", d)
	}
	head := &log[len(log)-1]
	if head.Operation.IsTombstone() {
		return log, nil // Nothing comes after it.
	}
	// The log can be a mirror's copy. This asks past that, and says what the head is now.
	now, err := c.Data(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("reading the state of %s: %w", d, signui.Outside(err))
	}
	if now.CID != head.CID {
		return nil, fmt.Errorf("the directory's log of %s is behind: it has just changed. Run it again in a moment", d)
	}
	return log, nil
}

// head returns the last record of d's log, nil if there is no such DID.
func (r *registryView) head(ctx context.Context, d string) (*store.OperationRecord, error) {
	log, err := r.log(ctx, d)
	if err != nil || len(log) == 0 {
		return nil, err
	}
	return &log[len(log)-1], nil
}

// live is head for a DID that a command is to change.
func (r *registryView) live(ctx context.Context, d string) (*store.OperationRecord, error) {
	if !did.CanExist(d) {
		return nil, fmt.Errorf("%s is no did:dimo DID", signui.Quote(d))
	}
	head, err := r.head(ctx, d)
	switch {
	case err != nil:
		return nil, err
	case head == nil:
		return nil, fmt.Errorf("the directory holds no %s", d)
	case head.Operation.IsTombstone():
		return nil, fmt.Errorf("%s has been deactivated, for good", d)
	}
	return head, nil
}

func (r *registryView) Exists(ctx context.Context, d string) (bool, error) {
	log, err := r.log(ctx, d)
	return len(log) > 0, err
}

func (r *registryView) GetLatest(ctx context.Context, d string) (*store.OperationRecord, error) {
	return r.head(ctx, d)
}

func (r *registryView) GetLog(ctx context.Context, d string) ([]store.OperationRecord, error) {
	return r.log(ctx, d)
}

func (r *registryView) LogSize(ctx context.Context, d string) (ops int, bytes int64, err error) {
	log, err := r.log(ctx, d)
	if err != nil {
		return 0, 0, err
	}
	for i := range log {
		encoded, err := json.Marshal(&log[i].Operation)
		if err != nil {
			return 0, 0, err
		}
		bytes += int64(len(encoded))
	}
	return len(log), bytes, nil
}

func (r *registryView) Head(ctx context.Context, d string) (op *did.Operation, cid string, ok bool, err error) {
	head, err := r.head(ctx, d)
	if err != nil || head == nil {
		return nil, "", false, err
	}
	return &head.Operation, head.CID, true, nil
}

// eras is the control history of a car.
func (r *registryView) eras(ctx context.Context, d string) (*control.State, error) {
	log, err := r.log(ctx, d)
	if err != nil {
		return nil, err
	}
	ops := make([]did.Operation, len(log))
	for i := range log {
		ops[i] = log[i].Operation
	}
	return did.ResolveControlState(d, ops), nil
}

// anyLength is the most operations that a log may have here. How many the registry takes is
// a setting of its own (MAX_OPERATIONS_PER_DID), which it does not tell: a log that it has
// is no longer than that, and one that is full it refuses to add to by itself.
const anyLength = math.MaxInt

// preview says why the registry would refuse op once signer, a did:key, has signed it,
// nil if it would not.
func (r *registryView) preview(ctx context.Context, d string, op *did.UnsignedOperation, signer string, now time.Time) error {
	return refusal(handlers.NewValidator(r, r.network, anyLength).Preview(ctx, d, op, signer, now, r.sunset.at))
}

// check is preview for a signed operation, and checks the signature too.
func (r *registryView) check(ctx context.Context, d string, op *did.Operation, now time.Time) error {
	_, err := handlers.NewValidator(r, r.network, anyLength).CheckSubmission(ctx, d, op, now, r.sunset.at)
	return refusal(err)
}

// explained is an error in other words than its own.
type explained struct {
	text string
	err  error
}

func (e explained) Error() string { return e.text }
func (e explained) Unwrap() error { return e.err }

// refusal puts a Rejection in the words of the registry's answer, without the HTTP
// status.
func refusal(err error) error {
	if rej, ok := handlers.IsRejection(err); ok {
		return explained{signui.Line(fmt.Sprintf("the registry would refuse this operation: %v", rej.Body["error"])), err}
	}
	return err
}

// sunset is what a directory says of the time from which on classical signatures count
// for nothing and commitments open. That none is set and that it cannot be known are two
// different answers, and with neither may anybody go by a sunset that has passed.
type sunset struct {
	at      *time.Time
	unknown error // why it cannot be known, nil if it is
}

func readSunset(ctx context.Context, c *client.Client) (sunset, error) {
	at, err := c.Sunset(ctx)
	if errors.Is(err, client.ErrSunsetUnknown) {
		return sunset{unknown: err}, nil
	}
	if err != nil {
		return sunset{}, fmt.Errorf("reading the sunset: %w", signui.Outside(err))
	}
	return sunset{at: at}, nil
}

// phase is where a time stands to the sunset. A command that needs the sunset to have
// passed takes sunsetPassed alone (open). A warning about what the sunset does can't treat
// sunsetUnknown as if it had not passed.
type phase int

const (
	sunsetUnknown phase = iota
	sunsetNone
	sunsetAhead
	sunsetPassed
)

func (s sunset) phase(now time.Time) phase {
	switch {
	case s.unknown != nil:
		return sunsetUnknown
	case s.at == nil:
		return sunsetNone
	case now.Before(*s.at):
		return sunsetAhead
	default:
		return sunsetPassed
	}
}

func (s sunset) describe(now time.Time) string {
	switch s.phase(now) {
	case sunsetNone:
		return "none is set"
	case sunsetAhead:
		return s.at.Format(time.RFC3339) + ", still to come"
	case sunsetPassed:
		return s.at.Format(time.RFC3339) + ", which has passed"
	default:
		return fmt.Sprintf("not known (%v)", s.unknown)
	}
}

// open fails until the sunset has passed, as every commitment stays shut until then. It
// says which of the reasons it is.
func (s sunset) open(now time.Time) error {
	switch s.phase(now) {
	case sunsetPassed:
		return nil
	case sunsetNone:
		return fmt.Errorf("%w, and none is set: nobody can say yet when that will be", did.ErrRevealBeforeSunset)
	case sunsetAhead:
		return fmt.Errorf("%w, which is at %s", did.ErrRevealBeforeSunset, s.at.Format(time.RFC3339))
	default:
		return fmt.Errorf("%w, and whether that has passed cannot be known: %v. Ask again, or another directory (--server)", did.ErrRevealBeforeSunset, s.unknown)
	}
}
