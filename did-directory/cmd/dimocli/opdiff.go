package main

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/app"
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

// carController is the DID that a car's commitment opens to. The opening proves which DID
// that is. What it is worth is in its log, so that is the directory's word.
type carController struct {
	did     string
	era     uint64
	unasked bool      // the directory was not asked about it (--offline-head)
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
		c.unasked, c.what = true, "of a class that nobody has looked up"
		return c, nil
	}
	head, err := r.head(ctx, c.did)
	switch {
	case err != nil:
		return nil, fmt.Errorf("the car's controller: %w", err)
	case head == nil:
		c.what = "which the directory says it does not hold"
	case head.Operation.IsControlled():
		c.what = "which is a car itself and can control nothing"
	default:
		c.state = did.StateOf(&head.Operation)
		c.what = "class " + className(c.state) + ", says the directory"
	}
	return c, nil
}

// fits reports whether o opens the commitment that the car has, or the one it gets.
func (p *proposal) fits(o control.Opening) bool {
	commitments := []*string{p.op.ControlCommitment}
	if p.head != nil {
		commitments = append(commitments, p.head.Operation.ControlCommitment)
	}
	return slices.ContainsFunc(commitments, func(c *string) bool { return c != nil && control.Verify(*c, o) == nil })
}

func (c *carController) String() string { return signui.Quote(c.did) + ",\n" + c.what }

func className(s did.State) string {
	return map[did.State]string{did.StateClassical: "C (classical)", did.StateCommitted: "K (committed)",
		did.StateLocked: "L (locked)", did.StateTombstone: "T (deactivated)"}[s]
}

// mostEntries is how many entries of a list are shown for each verb. A new operation has
// no more keys than that.
const mostEntries = did.MaxVerificationMethods

// indent is where the second row of an entry begins.
const indent = "\n           "

// entry is one thing that a DID has: its value, which is compared, and how it is shown.
// Two values can look the same, once they are cut.
type entry struct{ value, shown string }

// section is a list of what the DID has before an operation and after it.
type section struct {
	title, short  string
	before, after []entry
	// first says what is so about the first entry, "" if it is one like the others.
	first string
}

// rows says what the operation does to the list: what goes, what comes, what stays, and
// which entry is the first one from now on if that counts. cut is true if there is more of
// one of them than is shown.
func (s *section) rows() (changes, stays []string, cut bool) {
	was, is := counts(s.before), counts(s.after)
	add := func(rows []string, verb string, list []entry, belongs func(value string) (more string, ok bool)) []string {
		seen := map[string]bool{}
		for _, e := range list {
			more, ok := belongs(e.value)
			if !ok || seen[e.value] {
				continue
			}
			if seen[e.value] = true; len(seen) <= mostEntries {
				rows = append(rows, "  "+verb+"  "+e.shown+more)
			}
		}
		if n := len(seen) - mostEntries; n > 0 {
			rows, cut = append(rows, fmt.Sprintf("  %s  %d more, which are not shown", verb, n)), true
		}
		return rows
	}
	changes = add(changes, "removes", s.before, func(v string) (string, bool) { return "", is[v] == 0 })
	changes = add(changes, "adds   ", s.after, func(v string) (string, bool) {
		if is[v] > 1 {
			return fmt.Sprintf(indent+"%d times", is[v]), was[v] == 0
		}
		return "", was[v] == 0
	})
	changes = add(changes, "changes", s.after, func(v string) (string, bool) {
		if was[v] == 2 && is[v] == 1 {
			return indent + "one of two equal entries goes", true
		}
		return fmt.Sprintf(indent+"it was there %d times, and is then there %d times", was[v], is[v]), was[v] > 0 && was[v] != is[v]
	})
	stays = add(stays, "keeps  ", s.after, func(v string) (string, bool) { return "", was[v] == is[v] })
	// The order is a part of what is signed.
	kept := func(list []entry) (values []string) {
		for _, e := range list {
			if was[e.value] == is[e.value] {
				values = append(values, e.value)
			}
		}
		return values
	}
	if !slices.Equal(kept(s.before), kept(s.after)) {
		changes = append(changes, "  the order changes")
	}
	if s.first != "" && len(was) > 0 && len(is) > 1 && s.before[0].value != s.after[0].value {
		changes = append(changes, "  first    "+s.after[0].shown+indent+s.first)
	}
	return changes, stays, cut
}

func counts(list []entry) map[string]int {
	n := make(map[string]int, len(list))
	for _, e := range list {
		n[e.value]++
	}
	return n
}

// screen shows the strings of an operation, and keeps in mind whether one was cut.
type screen struct{ cut bool }

func (s *screen) quote(text string) string {
	s.cut = s.cut || signui.Cut(text)
	return signui.Quote(text)
}

func (s *screen) name(text string) string {
	s.cut = s.cut || signui.Cut(text)
	return signui.Name(text)
}

// describe says in words what the operation does. Every field of it is there, and one
// whose type it does not know is an error: nobody may sign what they were shown a part
// of. A text that is too long to show is cut, and that is one of the warnings.
//
// No string of the operation is shown but through signui, and none of the state before it,
// which no rule has looked at. The keys that change are there twice, the second time after
// all that anybody else could have written.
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
	var s screen
	row := func(name, format string, args ...any) {
		fmt.Fprintf(&b, "  %-10s %s\n", name, fmt.Sprintf(format, args...))
	}
	says := ", says the directory"
	if p.view.sunset.unknown != nil {
		says = "" // describe says why it is not known.
	}
	b.WriteString("The operation\n")
	row("DID", "%s", p.whose)
	row("type", "%s: %s", op.Type, what)
	if op.Network != "" {
		row("network", "%s", s.name(op.Network))
	}
	switch {
	case p.head == nil:
		row("follows", "nothing: it is the first one")
	case p.from != "":
		row("follows", "%s"+indent+"  which is in %s", s.name(p.head.CID), signui.Name(p.from))
	default:
		row("follows", "%s"+indent+"  the DID's latest operation, says the directory", s.name(p.head.CID))
	}
	if op.EffectiveAt != nil {
		row("effective", "%s", s.name(*op.EffectiveAt))
	}
	if op.RevokeSince != nil {
		row("revokes", "what was granted since %s", s.name(*op.RevokeSince))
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
	row("sunset", "%s", p.view.sunset.describe(now)+says)
	if p.view.c != nil {
		row("directory", "%s", signui.Name(p.view.c.BaseURL()))
	}

	if r := op.PQReveal; r != nil {
		commitment, err := pqcommit.Commit(r.Key, r.Salt)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "\nReveals the key that signs now, and the salt that opens the commitment to it\n  %s\n", commitment)
	}
	if r := op.ControlReveal; r != nil {
		fmt.Fprintf(&b, "\nReveals who controls the car, and the salt that opens the commitment to them\n"+
			"  %s, in era %d,\n  by the keys of its operation %s\n", s.quote(r.Controller), r.Era, s.name(r.ControllerHead))
	}

	rotation := section{title: "Rotation keys, which can change the DID", short: "rotation keys",
		before: each(before.RotationKeys, signui.DescribeKey), after: each(op.RotationKeys, signui.DescribeKey), first: "is the first one now"}
	if did.StateOf(op) != did.StateLocked { // It takes no ML-DSA key.
		rotation.first += ", and dimocli rotate goes by the first"
	}
	signing := section{title: "Verification methods, which sign in and sign data as the DID", short: "verification methods",
		before: s.methods(before), after: s.methods(op)}
	var none []string
	var final strings.Builder // the keys that change
	same := p.head != nil && op.Type == did.OpTypeCreate && op.PQReveal == nil && op.ControlReveal == nil
	list := func(l section) {
		if len(l.before)+len(l.after) == 0 {
			none = append(none, l.short)
			return
		}
		changes, stays, cut := l.rows()
		s.cut, same = s.cut || cut, same && len(changes) == 0
		fmt.Fprintf(&b, "\n%s\n%s\n", l.title, strings.Join(append(changes, stays...), "\n"))
	}
	if op.IsTombstone() {
		// It has no other state (did.ErrTombstoneState).
		fmt.Fprintf(&b, "\n%s\n", signui.Fill("The DID ends with it: its keys, names, services and commitments count for nothing after it"))
		list(section{title: "How the car is deleted", short: "delete marker", after: s.services(op)})
	} else {
		list(rotation)
		list(section{title: "Commitments to post-quantum keys, which can take the DID over after the sunset", short: "commitments",
			before: each(before.PQCommits, s.name), after: each(op.PQCommits, s.name)})
		if op.IsControlled() || before.IsControlled() {
			list(section{title: "Control commitment, which hides who controls the car", short: "control commitment",
				before: s.commitment(before.ControlCommitment, p.before), after: s.commitment(op.ControlCommitment, p.after)})
		}
		list(signing)
		list(section{title: "Services", short: "services", before: s.services(before), after: s.services(op)})
		list(section{title: "Also known as", short: "other names", before: each(before.AlsoKnownAs, s.quote), after: each(op.AlsoKnownAs, s.quote)})
		// The rotation keys are the last, so nothing at all stands between them and the question.
		for _, l := range []section{signing, rotation} {
			if changes, _, _ := l.rows(); len(changes) > 0 {
				fmt.Fprintf(&final, "%s\n%s\n", l.title, strings.Join(changes, "\n"))
			}
		}
	}
	if none != nil {
		fmt.Fprintf(&b, "\n%s\n", signui.Fill("None, before it or after: "+strings.Join(none, ", ")))
	}
	if same {
		b.WriteString("\nNOTE: this operation changes nothing.\n")
	}
	for _, w := range p.warnings(now) {
		fmt.Fprintf(&b, "\n%s\n", w)
	}
	if s.cut {
		fmt.Fprintf(&b, "\n%s\n", paragraph("WARNING: not all of what you sign is shown. What is marked as cut, or as not shown, is too "+
			"long for that. Read it in the operation itself before you sign."))
	}
	if final.Len() > 0 {
		fmt.Fprintf(&b, "\nWARNING: the keys that change, once more. Compare each with the one you expect.\n%s", final.String())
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
		return "hands the car to a new" + indent + "  controller, and starts " + next, nil
	case did.OpTypeMove:
		return "hands " + current + " of the car to another" + indent + "  controller", nil
	case did.OpTypeRevokeSince:
		return "revokes what was granted," + indent + "  ends " + current + " and starts " + next, nil
	case did.OpTypeTombstone:
		return "deactivates the DID", nil
	default:
		return "", fmt.Errorf("this dimocli does not know what an operation of the type %s does, so nobody can sign it here", signui.Quote(p.op.Type))
	}
}

// each returns the strings of list as show shows them.
func each(list []string, show func(string) string) []entry {
	out := make([]entry, 0, len(list))
	for _, s := range list {
		out = append(out, entry{s, show(s)})
	}
	return out
}

// listed shows each string of list on a row of its own, below the row it follows.
func listed(list []string, show func(string) string) string {
	var b strings.Builder
	for _, s := range list {
		b.WriteString("\n  " + show(s))
	}
	return b.String()
}

func (s *screen) commitment(c *string, who *carController) []entry {
	switch {
	case c == nil:
		return nil
	case who == nil:
		return each([]string{*c}, s.name)
	default:
		shown := strings.ReplaceAll(who.String(), "\n", indent)
		return []entry{{*c, s.name(*c) + indent + "to " + shown}}
	}
}

func (s *screen) methods(op *did.Operation) []entry {
	out := make([]entry, 0, len(op.VerificationMethods))
	for _, id := range slices.Sorted(maps.Keys(op.VerificationMethods)) {
		key := op.VerificationMethods[id]
		out = append(out, entry{fmt.Sprintf("%q %q", id, key), "#" + s.name(id) + indent + signui.DescribeKey(key)})
	}
	return out
}

// services lists those that DIMO's programs act on first. Not all of a long list is shown,
// and whoever wrote the operation must not be able to push one of them out of view.
func (s *screen) services(op *did.Operation) []entry {
	rank := func(id string) int {
		switch {
		case id == control.DeleteServiceID, id == control.PriorEraServiceID, id == OrgHostServiceID, id == app.ServiceID, app.IsRedirectServiceID(id):
			return 0
		case strings.HasPrefix(id, "dimo_"): // It may mean something to a newer program than this.
			return 1
		default:
			return 2
		}
	}
	out := make([]entry, 0, len(op.Services))
	for _, id := range slices.SortedFunc(maps.Keys(op.Services), func(a, b string) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), strings.Compare(a, b))
	}) {
		v := op.Services[id]
		out = append(out, entry{fmt.Sprintf("%q %q %q", id, v.Type, v.Endpoint),
			fmt.Sprintf("#%s  %s  %s", s.name(id), s.quote(v.Type), s.quote(v.Endpoint))})
	}
	return out
}

// paragraph is a warning or a note: dimocli's own words, and below them, each on a line of
// its own, what is from outside.
func paragraph(own string, shown ...string) string {
	return strings.Join(append([]string{signui.Fill(own)}, shown...), "\n")
}

// warnings returns what a person could miss in the list, or what does not show there.
func (p *proposal) warnings(now time.Time) []string {
	var out []string
	warn := func(own string, shown ...string) { out = append(out, paragraph("WARNING: "+own, shown...)) }
	note := func(own string, shown ...string) { out = append(out, paragraph("NOTE: "+own, shown...)) }

	op, before := p.op.Signed("", ""), &did.Operation{}
	was := did.State("")
	if p.head != nil {
		before = &p.head.Operation
		was = did.StateOf(before)
	}
	is, car := did.StateOf(op), op.IsControlled()

	if op.IsTombstone() {
		warn("this deactivates the DID for good. No key and nobody can bring it back.")
		switch {
		case op.Services[control.DeleteServiceID].Endpoint == control.DeleteModeHard:
			warn("it is a hard delete: from now on the car's history is refused to everybody, its owner included.")
		case !before.IsControlled():
			warn("if the DID controls cars, nobody can act for them through it after this. Hand them over first. " +
				"The registry does not know which cars those are.")
		}
	}

	switch {
	case is == did.StateLocked && p.head != nil && was != did.StateLocked:
		warn("this locks the DID. From now on only the ML-DSA rotation keys can change it. No classical key can undo that, " +
			"not even the one it had until now.")
	case was == did.StateLocked && (is == did.StateCommitted || is == did.StateClassical):
		warn("this unlocks the DID: it goes from class L to " + string(is) + ". " + p.afterUnlock(now, is, car))
	}
	if car && is == did.StateLocked && (was != did.StateLocked || !p.keepsController()) {
		p.warnController(warn)
	}
	if is == did.StateLocked && distinct(op.RotationKeys) == 1 {
		if car {
			warn("one rotation key is left. If it is lost, only the car's controller can change the car, and only after the sunset.")
		} else {
			warn("one rotation key is left. If it is lost, nobody can ever change this DID again. There is no recovery: keep two.")
		}
	}
	if is == did.StateClassical && was != did.StateClassical {
		warn("this leaves the DID without a post-quantum key and without a commitment. From the sunset on nobody can change it any more.")
	}
	// Whoever controls a car with classical keys after the sunset is all that is left to it.
	if is == did.StateCommitted && car {
		p.warnStranded(now, was, warn, note)
	}

	if slices.Contains(before.RotationKeys, p.signer) && !op.IsTombstone() && !slices.Contains(op.RotationKeys, p.signer) {
		warn("this takes a rotation key away from you. The key that signs now can change nothing on this DID after it.")
	}
	if n := p.dropped(op, before); n > 0 && !op.IsTombstone() {
		warn(fmt.Sprintf("this drops commitments of the DID, %d in all. The keys and recovery codes behind them can't take the DID over any "+
			"more, and their openings are worth nothing.", n))
	}
	if is != did.StateTombstone && slices.ContainsFunc(op.PQCommits, func(c string) bool { return !slices.Contains(before.PQCommits, c) }) {
		note("a commitment hides its key, and whoever has that key can take the DID after the sunset. Each one that is added must be " +
			"yours: your openings file lists them.")
	}

	controller, who := p.newController()
	switch op.Type {
	case did.OpTypeCreate:
		if car && p.head == nil {
			warn("this sets who controls the car. "+controller, who...)
		}
	case did.OpTypeTransfer:
		warn("this changes who controls the car, from its effective time on. "+controller, who...)
		if op.Services[control.PriorEraServiceID].Endpoint == control.PriorEraErasable {
			warn("it lets the new controller erase the car's history from before the transfer.")
		}
	case did.OpTypeMove:
		warn("this changes who controls the car, and with it who reads the history of its whole era. "+controller, who...)
	case did.OpTypeRevokeSince:
		warn("this replaces the car's control commitment. It should be to the same controller as before. "+controller, who...)
	}
	if r := op.ControlReveal; r != nil {
		warn("this makes public, for good, who controls this car:", signui.Quote(r.Controller))
	}
	if signsIn(before) && !op.IsTombstone() && !signsIn(op) {
		note("none of the verification methods is a rotation key any more. dauth gives the scope approve only to a sign-in with a " +
			"rotation key, so it will refuse that to this DID.")
	}
	if at := op.EffectiveAt; at != nil {
		if t, err := time.Parse(time.RFC3339, *at); err == nil {
			note(fmt.Sprintf("the registry takes this operation only until %s, %d minutes after its effective time.",
				t.Add(did.MaxClockSkew).UTC().Format(time.RFC3339), int(did.MaxClockSkew.Minutes())))
		}
	}
	out = append(out, p.notes...)
	switch {
	case p.from != "":
		out = append(out, p.unasked())
	case p.view.c != nil && (p.head != nil || p.after != nil):
		note("what the directory says is its word alone. The signatures of every operation that it showed were checked here, so " +
			"without a key of the operation's DID it can't have made one up. It can hold back newer ones, and it can be wrong about the sunset.")
	}
	return out
}

// warnController says what a car that is locked owes its controller.
func (p *proposal) warnController(warn func(string, ...string)) {
	const why = "A locked car is only as strong as its controller: whoever takes the controller with its classical key before the sunset " +
		"has this car after it. Lock the controller first."
	switch {
	case p.after == nil:
		warn("nobody has checked that the car's controller is locked. " + why +
			" The registry does not know who that is: the opening of the control commitment tells (--opening-file).")
	case p.after.unasked:
		warn("nobody has checked that the car's controller is locked. "+why+" The controller is", p.after.String())
	case p.after.state != did.StateLocked:
		warn("the car's controller is not locked. "+why+" The controller is", p.after.String())
	}
}

// afterUnlock says what the classical keys that a DID is given back are good for.
func (p *proposal) afterUnlock(now time.Time, is did.State, car bool) string {
	nothing := "classical keys can change nothing any more: only a key that it is committed to can."
	switch {
	case car:
		nothing = "classical keys can change nothing any more: only the post-quantum keys of its controller can."
	case is == did.StateClassical:
		nothing = "classical keys can change nothing any more."
	}
	switch s := p.view.sunset; s.phase(now) {
	case sunsetNone:
		return "A classical key can change it again."
	case sunsetAhead:
		return "A classical key can change it again, until the sunset at " + s.at.Format(time.RFC3339) + ". After that its " + nothing
	case sunsetPassed:
		return "Its " + nothing
	default:
		return "If the sunset has passed, and that is not known here, then its " + nothing
	}
}

// warnStranded says whether anybody can change a car after an operation that leaves it
// classical keys, from the sunset on. The registry can't tell: it does not know the
// controller.
//
// That it isn't known whether the sunset has passed is a reason to warn, not to be
// silent: nobody can take such an operation back.
func (p *proposal) warnStranded(now time.Time, was did.State, warn, note func(string, ...string)) {
	when, sunset := "", p.view.sunset
	switch sunset.phase(now) {
	case sunsetNone:
		return
	case sunsetPassed:
		when = "the sunset has passed. After it"
	case sunsetAhead:
		when = "the sunset is at " + sunset.at.Format(time.RFC3339) + ". From then on"
	default:
		when = "it is not known here whether the sunset has passed. If it has,"
	}
	keeps := p.keepsController()
	if sunset.phase(now) != sunsetPassed && was == did.StateCommitted && keeps {
		return // It is so for the car already.
	}
	const only = " only the car's controller can change a car with classical keys, "
	const lost = " If it has no post-quantum key and no commitment, nobody can ever change this car again."
	switch {
	case p.after == nil:
		whose := "the controller's"
		if !keeps {
			whose = "the new controller's"
		}
		warn(when + only + "and " + whose + " class can't be checked." + lost +
			" The registry does not know who the controller is: the opening of the control commitment tells (--opening-file).")
	case p.after.unasked:
		warn(when+only+"and nobody has checked that it can."+lost+" The controller is", p.after.String())
	case p.after.state == did.StateCommitted:
		note(when+only+"and this one can only once it has revealed a post-quantum key:", p.after.String())
	case p.after.state != did.StateLocked:
		warn("nobody could ever change this car again. "+strings.ToUpper(when[:1])+when[1:]+only+
			"and this one has no post-quantum key and no commitment:", p.after.String())
	}
}

// keepsController reports that the car has the controller it had. A transfer and a move
// are there to change it, and any other commitment can be to somebody else, so then it
// takes both openings to know.
func (p *proposal) keepsController() bool {
	if p.before != nil && p.after != nil {
		return p.before.did == p.after.did
	}
	if p.head == nil || p.op.Type == did.OpTypeTransfer || p.op.Type == did.OpTypeMove {
		return false
	}
	was, is := p.head.Operation.ControlCommitment, p.op.ControlCommitment
	return was != nil && is != nil && *was == *is
}

// newController says who controls the car once the operation counts.
func (p *proposal) newController() (own string, shown []string) {
	if p.after != nil {
		return "By your opening the controller is then", []string{p.after.String()}
	}
	return "The commitment hides who the controller is then: sign only if you have it from somebody you trust.", nil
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
	return paragraph("NOT CHECKED against the registry, because of --offline-head:\n"+
		"  - whether the operation in that file is still the DID's latest"+whose+"\n"+
		"  - whether the sunset has passed, after which a classical signature counts for nothing\n"+
		"  - what the DID was before that operation: its earlier eras and commitments\n"+
		"The file is", signui.Name(p.from))
}
