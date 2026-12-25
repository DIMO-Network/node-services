package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/app"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
)

// appServices is the services map of a profile: dimo_app for the name and
// dimo_redirect_1 to _n for the redirect URIs, in order.
func appServices(name string, redirects []string) map[string]did.Service {
	out := map[string]did.Service{app.ServiceID: {Type: app.ServiceType, Endpoint: name}}
	for i, uri := range redirects {
		out[app.RedirectServiceID(i+1)] = did.Service{Type: app.RedirectServiceType, Endpoint: uri}
	}
	return out
}

// checkProfile runs the directory's rules on services before anything is
// signed, so a bad flag fails here with the same message the directory gives.
func checkProfile(services map[string]did.Service, controlled bool) error {
	ids := make([]string, 0, len(services))
	for id := range services {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	list := make([]app.Service, 0, len(ids))
	for _, id := range ids {
		list = append(list, app.Service{ID: id, Type: services[id].Type, Endpoint: services[id].Endpoint})
	}
	return app.ValidateServices(list, controlled)
}

// buildAppCreate is the options of dimocli create for an app: an ordinary
// uncontrolled DID (a #signing key, which /exchange client assertions use)
// whose services are the profile.
func buildAppCreate(name string, redirects []string) (createOptions, error) {
	if name == "" {
		return createOptions{}, errors.New("--name is required")
	}
	if len(redirects) > app.MaxRedirectURIs {
		return createOptions{}, fmt.Errorf("at most %d --redirect flags, got %d", app.MaxRedirectURIs, len(redirects))
	}
	services := appServices(name, redirects)
	if err := checkProfile(services, false); err != nil {
		return createOptions{}, err
	}
	return createOptions{Services: services}, nil
}

// walletKeyID is the verification method a person's DID carries; an org's
// carries OrgKeyID. Neither may take an app profile: an app is its own DID.
const walletKeyID = "wallet"

var redirectishID = regexp.MustCompile(`^dimo_redirect_[0-9]+$`)

// isAppish reports whether a service is part of an app profile, or looks like
// it: the id dimo_app, an id dimo_redirect_<digits>, or an app service type.
func isAppish(id string, s did.Service) bool {
	return id == app.ServiceID || redirectishID.MatchString(id) ||
		s.Type == app.ServiceType || s.Type == app.RedirectServiceType
}

// keptRedirects is the current redirect URIs, renumbered from 1 in their
// numeric order, when every one can stay: each is under an id dimo_redirect_1
// to _10 with the right type, valid, and none repeats.
func keptRedirects(services map[string]did.Service) ([]string, error) {
	errBroken := errors.New("a current redirect URI breaks the rules; pass --redirect or --clear-redirects")
	var kept []string
	seen := map[string]struct{}{}
	for n := 1; n <= app.MaxRedirectURIs; n++ {
		s, ok := services[app.RedirectServiceID(n)]
		if !ok {
			continue
		}
		if s.Type != app.RedirectServiceType || app.ValidateRedirectURI(s.Endpoint) != nil {
			return nil, errBroken
		}
		if _, dup := seen[s.Endpoint]; dup {
			return nil, errors.New("current redirect URIs repeat; pass --redirect or --clear-redirects")
		}
		seen[s.Endpoint] = struct{}{}
		kept = append(kept, s.Endpoint)
	}
	for id, s := range services {
		if !app.IsRedirectServiceID(id) && (redirectishID.MatchString(id) || s.Type == app.RedirectServiceType) {
			return nil, errBroken
		}
	}
	return kept, nil
}

// hasAppService reports whether services carry an app service, of any
// validity: dimo_app or one of dimo_redirect_1 to _10.
func hasAppService(services map[string]did.Service) bool {
	for id := range services {
		if id == app.ServiceID || app.IsRedirectServiceID(id) {
			return true
		}
	}
	return false
}

// checkAppHead refuses a head that cannot take an app profile, as the SDK's
// buildAppUpdate does, without validating the profile it carries: an app
// published before the rules, or under a looser rule, must be repairable.
//   - A head with any app service (dimo_app or dimo_redirect_N, of any
//     validity) is an app: only the structural checks of the app-DID policy
//     apply (plc_operation, not controlled, a rotation key, a verification
//     method). It may carry #wallet or #dimo_org, as assertAppDid allows.
//   - Otherwise it must be a plain DID: a live plc_operation with no control
//     commitment, no services at all, and no #wallet (a person's) or
//     #dimo_org (an org's) key, so never a car, a person or an org.
func checkAppHead(head *did.Operation) error {
	if head.IsTombstone() {
		return errors.New("a deactivated DID cannot take an app profile")
	}
	if hasAppService(head.Services) {
		switch {
		case head.Type != did.OpTypeCreate:
			return errors.New("an app DID operation must be a plc_operation")
		case head.IsControlled():
			return errors.New("a controlled DID cannot carry an app profile")
		case len(head.RotationKeys) == 0:
			return errors.New("an app DID needs a rotation key")
		case len(head.VerificationMethods) == 0:
			return errors.New("an app DID needs at least one verification method")
		}
		return nil
	}
	if head.IsControlled() || head.Type != did.OpTypeCreate {
		return errors.New("a controlled DID cannot carry an app profile")
	}
	for _, fragment := range []string{walletKeyID, OrgKeyID} {
		if _, ok := head.VerificationMethods[fragment]; ok {
			return fmt.Errorf("a DID with #%s is a person's or an org's and cannot take an app profile; an app is its own DID", fragment)
		}
	}
	if len(head.Services) > 0 {
		return errors.New("only a DID with no services can take its first app profile")
	}
	return nil
}

// checkAppDID is the SDK's app-DID policy (assertAppDid) on op: a
// plc_operation with no control commitment, a rotation key, a verification
// method, and a valid app profile with its dimo_app service. Other keys and
// services may sit beside the profile. The directory checks the keys decode.
func checkAppDID(op *did.Operation) error {
	switch {
	case op.Type != did.OpTypeCreate:
		return errors.New("an app DID operation must be a plc_operation")
	case op.IsControlled():
		return errors.New("a controlled DID cannot carry an app profile")
	case len(op.RotationKeys) == 0:
		return errors.New("an app DID needs a rotation key")
	case len(op.VerificationMethods) == 0:
		return errors.New("an app DID needs at least one verification method")
	}
	if err := checkProfile(op.Services, false); err != nil {
		return err
	}
	if _, ok := op.Services[app.ServiceID]; !ok {
		return fmt.Errorf("an app DID must carry the %s service", app.ServiceID)
	}
	return nil
}

// buildAppSet is a plc update of current (at prevCID) that replaces the
// profile and keeps every other service, the verification methods, the
// rotation keys and the aliases. current must be able to take a profile
// (checkAppHead); its own profile is not validated, so an app that breaks
// today's rules can be repaired. Replacing the profile removes every app-ish
// service (the id dimo_app, an id dimo_redirect_<digits>, or the type DimoApp
// or DimoRedirectUri) and keeps every other service. A nil name keeps the
// current name, only if it is valid and typed DimoApp. redirects replace
// every redirect URI; none keeps the current ones, renumbered from 1 in
// numeric order, only if every one is valid, correctly typed, under an id
// dimo_redirect_1 to _10 and not repeated (a DimoRedirectUri-typed service
// under any other id makes keeping refuse), unless clearRedirects removes
// them all. Only the new profile is validated.
func buildAppSet(current *did.Operation, prevCID string, name *string, redirects []string, clearRedirects bool) (*did.UnsignedOperation, error) {
	if err := checkAppHead(current); err != nil {
		return nil, err
	}
	switch {
	case clearRedirects && len(redirects) > 0:
		return nil, errors.New("--clear-redirects and --redirect cannot be given together")
	case len(redirects) > app.MaxRedirectURIs:
		return nil, fmt.Errorf("at most %d --redirect flags, got %d", app.MaxRedirectURIs, len(redirects))
	case name != nil && *name == "":
		return nil, errors.New("--name must not be empty")
	}
	// Every app-ish service goes: the id dimo_app, any id dimo_redirect_<digits>
	// (out-of-range ones too), or the type DimoApp or DimoRedirectUri. The new
	// profile is written in their place; every other service stays.
	services := make(map[string]did.Service, len(current.Services)+len(redirects))
	for id, s := range current.Services {
		if !isAppish(id, s) {
			services[id] = s
		}
	}
	var newName string
	if name != nil {
		newName = *name
	} else {
		cur, ok := current.Services[app.ServiceID]
		switch {
		case !ok && hasAppService(current.Services):
			return nil, errors.New("--name is required: this app has redirect URIs but no #" + app.ServiceID + " name")
		case !ok:
			return nil, errors.New("--name is required: this DID has no app profile yet")
		case cur.Type != app.ServiceType || app.ValidateAppName(cur.Endpoint) != nil:
			return nil, errors.New("the current name breaks the rules; pass --name")
		}
		newName = cur.Endpoint
	}
	if len(redirects) == 0 && !clearRedirects {
		kept, err := keptRedirects(current.Services)
		if err != nil {
			return nil, err
		}
		redirects = kept
	}
	for id, s := range appServices(newName, redirects) {
		services[id] = s
	}
	next := &did.Operation{
		Type:                did.OpTypeCreate,
		RotationKeys:        current.RotationKeys,
		VerificationMethods: current.VerificationMethods,
		AlsoKnownAs:         current.AlsoKnownAs,
		Services:            services,
		Prev:                &prevCID,
	}
	if err := checkAppDID(next); err != nil {
		return nil, err
	}
	return &did.UnsignedOperation{
		Type:                next.Type,
		RotationKeys:        next.RotationKeys,
		VerificationMethods: next.VerificationMethods,
		AlsoKnownAs:         next.AlsoKnownAs,
		Services:            next.Services,
		Prev:                next.Prev,
	}, nil
}

// executeAppSet publishes the plc update buildAppSet makes for didStr.
func executeAppSet(ctx context.Context, c *client.Client, tk *turnkeyFlags, didStr string, name *string, redirects []string, clearRedirects bool, out io.Writer) error {
	prevCID, current, err := getLatestCIDAndOp(ctx, c, didStr)
	if err != nil {
		return fmt.Errorf("getting latest state: %w", err)
	}
	unsigned, err := buildAppSet(current, prevCID, name, redirects, clearRedirects)
	if err != nil {
		return err
	}
	signer, err := resolveSigner(ctx, c, tk, didStr, current, purposeUpdate)
	if err != nil {
		return err
	}
	op, err := signOpWith(ctx, signer, unsigned)
	if err != nil {
		return err
	}
	resp, err := c.Submit(ctx, didStr, op)
	if err != nil {
		return fmt.Errorf("submitting update: %w", err)
	}
	fmt.Fprintf(out, "App profile updated: %s\n", resp.DID)
	fmt.Fprintf(out, "CID: %s\n", resp.CID)
	printProfile(out, unsigned.Services)
	return nil
}

func printProfile(out io.Writer, services map[string]did.Service) {
	fmt.Fprintf(out, "Name (#%s): %s\n", app.ServiceID, services[app.ServiceID].Endpoint)
	for n := 1; n <= app.MaxRedirectURIs; n++ {
		if s, ok := services[app.RedirectServiceID(n)]; ok {
			fmt.Fprintf(out, "Redirect (#%s): %s\n", app.RedirectServiceID(n), s.Endpoint)
		}
	}
}

// repeated collects a flag given more than once.
type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, ",") }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }

func runApp(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: dimocli app create --name <name> [--redirect <uri>...]\n       dimocli app set <did> [--name <name>] [--redirect <uri>... | --clear-redirects]")
		os.Exit(1)
	}
	switch args[0] {
	case "create":
		runAppCreate(args[1:])
	case "set":
		runAppSet(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "Unknown app command: %s\n", args[0])
		os.Exit(1)
	}
}

func runAppCreate(args []string) {
	fs := flag.NewFlagSet("app create", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "directory server URL")
	name := fs.String("name", "", "the app's name (required)")
	var redirects repeated
	fs.Var(&redirects, "redirect", "a redirect URI; repeat for up to 10")
	fs.Parse(args)

	opts, err := buildAppCreate(*name, redirects)
	if err != nil {
		fatal(err)
	}
	signer, err := localRootFor(opts)
	if err != nil {
		fatal(err)
	}
	c := client.New(*server)
	c.SetVerbose(isVerbose())
	if _, err := executeCreate(context.Background(), c, opts, signer, os.Stdout); err != nil {
		fatal(err)
	}
	printProfile(os.Stdout, opts.Services)
}

func runAppSet(args []string) {
	// The DID comes first, as in the usage line; flags follow.
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "Error: dimocli app set <did> [--name <name>] [--redirect <uri>... | --clear-redirects]")
		os.Exit(1)
	}
	didStr := args[0]
	fs := flag.NewFlagSet("app set", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "directory server URL")
	var name *string
	fs.Func("name", "the app's name (kept when omitted)", func(v string) error { name = &v; return nil })
	var redirects repeated
	fs.Var(&redirects, "redirect", "a redirect URI; given at least once, the redirects become exactly these")
	clearRedirects := fs.Bool("clear-redirects", false, "remove every redirect URI (not with --redirect)")
	tk := bindTurnkeyFlags(fs)
	fs.Parse(args[1:])
	if err := tk.validate(); err != nil {
		fatal(err)
	}

	c := client.New(*server)
	c.SetVerbose(isVerbose())
	if err := executeAppSet(context.Background(), c, tk, didStr, name, redirects, *clearRedirects, os.Stdout); err != nil {
		fatal(err)
	}
}
