package main

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
)

// proposal is an operation that somebody is asked to sign, with what they have to know
// about it. Its operation has passed every rule of the registry but the signature's.
type proposal struct {
	view   *registryView
	did    string                 // the DID, as view has it
	whose  string                 // the DID, as far as it is known
	head   *store.OperationRecord // what the operation follows, nil for a genesis
	op     *did.UnsignedOperation // to the byte what is signed
	signer string                 // the did:key that signs it

	// from is the file of an --offline-head, "" when the registry was asked.
	from string
	// era is the number of the car's era before the operation, not ok if it is not
	// known or there is none.
	era   uint64
	eraOK bool
	// before and after are who controls the car, nil if no opening at hand tells.
	before, after *carController
	// notes are what the command adds to the warnings.
	notes []string
}

// carController is the DID that a car's commitment opens to.
type carController struct {
	did     string
	era     uint64
	unasked bool      // the registry was not asked about it (--offline-head)
	state   did.State // "" when unasked, and for what can control nothing
	what    string    // state in words
}

// controllerOf opens commitment with one of openings, and looks up whom that names.
// Without one that fits it is nil: the registry does not know who controls a car.
func (r *registryView) controllerOf(ctx context.Context, commitment *string, openings []control.Opening) (*carController, error) {
	if commitment == nil {
		return nil, nil //nolint:nilnil // not a car
	}
	i := slices.IndexFunc(openings, func(o control.Opening) bool { return control.Verify(*commitment, o) == nil })
	if i < 0 {
		return nil, nil //nolint:nilnil // not knowing is no error
	}
	if err := checkOpening(&openings[i]); err != nil {
		return nil, err
	}
	c := &carController{did: openings[i].Controller, era: openings[i].Era}
	if r.c == nil {
		c.unasked, c.what = true, "which was not looked up"
		return c, nil
	}
	head, err := r.head(ctx, c.did)
	switch {
	case err != nil:
		return nil, fmt.Errorf("the car's controller: %w", err)
	case head == nil:
		c.what = "which the registry does not hold"
	case head.Operation.IsControlled():
		c.what = "which is a car itself and can control nothing"
	default:
		c.state = did.StateOf(&head.Operation)
		c.what = "class " + className(c.state)
	}
	return c, nil
}

func (c *carController) String() string { return signui.Quote(c.did) + ", " + c.what }

func className(s did.State) string {
	return map[did.State]string{did.StateClassical: "C (classical)", did.StateCommitted: "K (committed)",
		did.StateLocked: "L (locked)", did.StateTombstone: "T (deactivated)"}[s]
}

// describe says in words what the operation does. Every field of it is there, and one
// whose type it does not know is an error: nobody may sign what they were shown a part
// of.
//
// No string of the operation is shown but through signui, and none of the state before it,
// which no rule has looked at.
func (p *proposal) describe(now time.Time) (string, error) {
	what, err := p.kind()
	if err != nil {
		return "", err
	}
	op, before := p.op.Signed("", ""), &did.Operation{}
	if p.head != nil {
		before = &p.head.Operation
	}

	var b strings.Builder
	row := func(name, format string, args ...any) {
		fmt.Fprintf(&b, "  %-10s %s\n", name, fmt.Sprintf(format, args...))
	}
	b.WriteString("The operation\n")
	row("DID", "%s", p.whose)
	row("type", "%s: %s", op.Type, what)
	if op.Network != "" {
		row("network", "%s", signui.Name(op.Network))
	}
	switch {
	case p.head == nil:
		row("follows", "nothing: it is the first one")
	case p.from != "":
		row("follows", "%s, which is in %s", signui.Name(p.head.CID), signui.Name(p.from))
	default:
		row("follows", "%s, the DID's latest one", signui.Name(p.head.CID))
	}
	if op.EffectiveAt != nil {
		row("effective", "%s", signui.Name(*op.EffectiveAt))
	}
	if op.RevokeSince != nil {
		row("revokes", "what was granted since %s", signui.Name(*op.RevokeSince))
	}
	row("signs now", "%s", signui.DescribeKey(p.signer))
	switch was, is := did.StateOf(before), did.StateOf(op); {
	case p.head == nil:
		row("class", "%s", className(is))
	case was == is:
		row("class", "%s, as before", className(is))
	default:
		row("class", "%s -> %s", className(was), className(is))
	}
	row("sunset", "%s", p.view.sunset.describe(now))

	if r := op.PQReveal; r != nil {
		commitment, err := pqcommit.Commit(r.Key, r.Salt)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "\nReveals the key that signs now, and the salt that opens the commitment to it\n  %s\n", commitment)
	}
	if r := op.ControlReveal; r != nil {
		fmt.Fprintf(&b, "\nReveals who controls the car, and the salt that opens the commitment to them\n  %s, in era %d, by the keys of its operation %s\n",
			signui.Quote(r.Controller), r.Era, signui.Name(r.ControllerHead))
	}

	var none []string
	section := func(title, short string, before, after []string) {
		if len(before)+len(after) == 0 {
			none = append(none, short)
			return
		}
		fmt.Fprintf(&b, "\n%s\n", title)
		for _, v := range before {
			if !slices.Contains(after, v) {
				fmt.Fprintf(&b, "  removes  %s\n", v)
			}
		}
		for _, v := range after {
			verb := "adds   "
			if slices.Contains(before, v) {
				verb = "keeps  "
			}
			fmt.Fprintf(&b, "  %s  %s\n", verb, v)
		}
	}
	if op.IsTombstone() {
		// It has no other state (did.ErrTombstoneState).
		b.WriteString("\nThe DID ends with it: its keys, names, services and commitments count for nothing after it\n")
		section("How the car is deleted", "delete marker", nil, services(op))
	} else {
		section("Rotation keys, which can change the DID", "rotation keys", each(before.RotationKeys, signui.DescribeKey), each(op.RotationKeys, signui.DescribeKey))
		section("Commitments to post-quantum keys, which can take the DID over after the sunset", "commitments", each(before.PQCommits, signui.Name), each(op.PQCommits, signui.Name))
		if op.IsControlled() || before.IsControlled() {
			section("Control commitment, which hides who controls the car", "control commitment",
				commitment(before.ControlCommitment, p.before), commitment(op.ControlCommitment, p.after))
		}
		section("Verification methods, which sign in and sign data as the DID", "verification methods", methods(before), methods(op))
		section("Services", "services", services(before), services(op))
		section("Also known as", "other names", each(before.AlsoKnownAs, signui.Quote), each(op.AlsoKnownAs, signui.Quote))
	}
	if none != nil {
		fmt.Fprintf(&b, "\nNone, before it or after: %s\n", strings.Join(none, ", "))
	}
	for _, w := range p.warnings(now) {
		fmt.Fprintf(&b, "\n%s\n", w)
	}
	return b.String() + "\n", nil
}

// kind says in words what an operation of the type does.
func (p *proposal) kind() (string, error) {
	next, current := "a new era", "the car's era"
	if p.eraOK {
		next, current = fmt.Sprintf("era %d", p.era+1), fmt.Sprintf("era %d", p.era)
	}
	switch p.op.Type {
	case did.OpTypeCreate:
		if p.head == nil {
			return "makes the DID", nil
		}
		return "an update", nil
	case did.OpTypeTransfer:
		return "hands the car to a new controller, and starts " + next, nil
	case did.OpTypeMove:
		return "hands " + current + " of the car to another controller", nil
	case did.OpTypeRevokeSince:
		return "revokes what was granted, ends " + current + " and starts " + next, nil
	case did.OpTypeTombstone:
		return "deactivates the DID", nil
	default:
		return "", fmt.Errorf("this dimocli does not know what an operation of the type %s does, so nobody can sign it here", signui.Quote(p.op.Type))
	}
}

// each returns the strings of list as show shows them.
func each(list []string, show func(string) string) []string {
	out := make([]string, 0, len(list))
	for _, s := range list {
		out = append(out, show(s))
	}
	return out
}

func commitment(c *string, who *carController) []string {
	switch {
	case c == nil:
		return nil
	case who == nil:
		return []string{signui.Name(*c)}
	default:
		return []string{fmt.Sprintf("%s\n           which your opening shows to be %s", signui.Name(*c), who)}
	}
}

func methods(op *did.Operation) []string {
	out := make([]string, 0, len(op.VerificationMethods))
	for _, id := range slices.Sorted(maps.Keys(op.VerificationMethods)) {
		out = append(out, fmt.Sprintf("#%s  %s", signui.Name(id), signui.DescribeKey(op.VerificationMethods[id])))
	}
	return out
}

func services(op *did.Operation) []string {
	out := make([]string, 0, len(op.Services))
	for _, id := range slices.Sorted(maps.Keys(op.Services)) {
		s := op.Services[id]
		out = append(out, fmt.Sprintf("#%s  %s  %s", signui.Name(id), signui.Quote(s.Type), signui.Quote(s.Endpoint)))
	}
	return out
}

// warnings returns what a person could miss in the list, or what does not show there.
func (p *proposal) warnings(now time.Time) []string {
	var out []string
	warn := func(format string, args ...any) { out = append(out, "WARNING: "+fmt.Sprintf(format, args...)) }
	note := func(format string, args ...any) { out = append(out, "NOTE: "+fmt.Sprintf(format, args...)) }

	op, before := p.op.Signed("", ""), &did.Operation{}
	was := did.State("")
	if p.head != nil {
		before = &p.head.Operation
		was = did.StateOf(before)
	}
	is, car := did.StateOf(op), op.IsControlled()

	if op.IsTombstone() {
		warn("this deactivates the DID for good. No key and nobody can bring it back.")
		if op.Services[control.DeleteServiceID].Endpoint == control.DeleteModeHard {
			warn("it is a hard delete: from now on the car's history is refused to everybody, its owner included.")
		}
	}

	switch {
	case is == did.StateLocked && p.head != nil && was != did.StateLocked:
		warn("this locks the DID. From now on only the ML-DSA rotation keys above can change it. No classical key\n" +
			"can undo that, not even the one it had until now.")
		if car {
			p.warnController(warn)
		}
	case was == did.StateLocked && (is == did.StateCommitted || is == did.StateClassical):
		warn("this unlocks the DID: it goes from class L to %s.%s", is, p.afterUnlock(now, is, car))
	}
	if is == did.StateLocked && distinct(op.RotationKeys) == 1 {
		if car {
			warn("one rotation key is left. If it is lost, only the car's controller can change the car, and only after\nthe sunset.")
		} else {
			warn("one rotation key is left. If it is lost, nobody can ever change this DID again. There is no recovery:\nkeep two.")
		}
	}
	if is == did.StateClassical && was != did.StateClassical {
		warn("this leaves the DID without a post-quantum key and without a commitment. From the sunset on nobody\ncan change it any more.")
	}
	// Whoever controls a car with classical keys after the sunset is all that is left to it.
	if is == did.StateCommitted && car && p.view.sunset.passed(now) {
		p.warnStranded(warn, note)
	}

	if slices.Contains(before.RotationKeys, p.signer) && !op.IsTombstone() && !slices.Contains(op.RotationKeys, p.signer) {
		warn("this takes a rotation key away from you. The key that signs now can change nothing on this DID after it.")
	}
	if n := p.dropped(op, before); n > 0 && !op.IsTombstone() {
		warn("this drops commitments of the DID, %d in all. The keys and recovery codes behind them can't take the DID\nover any more, and their openings are worth nothing.", n)
	}
	if is != did.StateTombstone && slices.ContainsFunc(op.PQCommits, func(c string) bool { return !slices.Contains(before.PQCommits, c) }) {
		note("a commitment hides its key, and whoever has that key can take the DID after the sunset. Each one that is\n" +
			"added must be yours: your openings file lists them.")
	}

	switch op.Type {
	case did.OpTypeTransfer:
		warn("this changes who controls the car, from %s on.\n%s", signui.Name(*op.EffectiveAt), p.newController())
		if op.Services[control.PriorEraServiceID].Endpoint == control.PriorEraErasable {
			warn("it lets the new controller erase the car's history from before the transfer.")
		}
	case did.OpTypeMove:
		warn("this changes who controls the car, and with it who reads the history of its whole era.\n%s", p.newController())
	case did.OpTypeRevokeSince:
		warn("this replaces the car's control commitment. It should be to the same controller as before.\n%s", p.newController())
	}
	if r := op.ControlReveal; r != nil {
		warn("this makes public, for good, that %s controls this car.", signui.Quote(r.Controller))
	}
	if signsIn(before) && !op.IsTombstone() && !signsIn(op) {
		note("none of the verification methods is a rotation key any more. dauth gives the scope approve only to a\n" +
			"sign-in with a rotation key, so it will refuse that to this DID.")
	}
	if at := op.EffectiveAt; at != nil {
		if t, err := time.Parse(time.RFC3339, *at); err == nil {
			note("the registry takes this operation only until %s, %s after its effective time.",
				t.Add(did.MaxClockSkew).UTC().Format(time.RFC3339), did.MaxClockSkew)
		}
	}
	out = append(out, p.notes...)
	if p.from != "" {
		out = append(out, p.unasked())
	}
	return out
}

// warnController says what a locked car owes its controller.
func (p *proposal) warnController(warn func(string, ...any)) {
	const why = "A locked car is only as strong as its controller: whoever takes the controller with its classical key before\n" +
		"the sunset has this car after it. Lock the controller first."
	switch {
	case p.after == nil:
		warn("nobody has checked that the car's controller is locked.\n%s\n"+
			"The registry does not know who that is: the opening of the control commitment tells (--opening-file).", why)
	case p.after.unasked:
		warn("nobody has checked that the car's controller is locked: %s.\n%s", p.after, why)
	case p.after.state != did.StateLocked:
		warn("the car's controller is not locked: %s.\n%s", p.after, why)
	}
}

func (p *proposal) afterUnlock(now time.Time, is did.State, car bool) string {
	switch {
	case !p.view.sunset.passed(now):
		return " A classical key can change it again, until the sunset."
	case car:
		return " Its classical\nkeys can change nothing any more: only the post-quantum keys of its controller can."
	case is == did.StateCommitted:
		return " Its classical\nkeys can change nothing any more: only a key that it is committed to can."
	default:
		return ""
	}
}

// warnStranded says whether anybody can change a car after an operation that leaves it
// classical keys, after the sunset. The registry cannot: it does not know the controller.
func (p *proposal) warnStranded(warn, note func(string, ...any)) {
	switch {
	case p.after == nil:
		warn("after the sunset only the car's controller can change a car with classical keys, and nobody has checked that\n" +
			"it can. If the controller has no post-quantum key and no commitment, nobody can ever change this car again.\n" +
			"The registry does not know who the controller is: the opening of the control commitment tells (--opening-file).")
	case p.after.state == did.StateCommitted:
		note("the car's controller, %s, can act for the car only once it has revealed a post-quantum key.", p.after)
	case p.after.state != did.StateLocked:
		warn("nobody could ever change this car again. After the sunset only its controller can change a car with\n"+
			"classical keys, and that one has no post-quantum key and no commitment:\n%s.", p.after)
	}
}

func (p *proposal) newController() string {
	if p.after != nil {
		return fmt.Sprintf("By your opening the controller is then %s.", p.after)
	}
	return "The commitment hides who the controller is then: sign only if you have it from somebody you trust."
}

// dropped counts the commitments that the operation takes away, less the one it opens.
func (p *proposal) dropped(op, before *did.Operation) int {
	n := 0
	for _, c := range before.PQCommits {
		opened := op.PQReveal != nil && pqcommit.Opens([]string{c}, op.PQReveal.Key, op.PQReveal.Salt)
		if !slices.Contains(op.PQCommits, c) && !opened {
			n++
		}
	}
	return n
}

// signsIn reports whether a verification method of op is a rotation key.
func signsIn(op *did.Operation) bool {
	for _, k := range op.VerificationMethods {
		if slices.Contains(op.RotationKeys, k) {
			return true
		}
	}
	return false
}

func distinct(keys []string) int {
	return len(slices.Compact(slices.Sorted(slices.Values(keys))))
}

// unasked is what only the registry could tell.
func (p *proposal) unasked() string {
	whose := ""
	if p.view.partial {
		whose = ", and whose DID it is"
	}
	return fmt.Sprintf("NOT CHECKED against the registry, because of --offline-head:\n"+
		"  - whether the operation in %s is still the DID's latest%s\n"+
		"  - whether the sunset has passed, after which a classical signature counts for nothing\n"+
		"  - what the DID was before that operation: its earlier eras and commitments", signui.Name(p.from), whose)
}
