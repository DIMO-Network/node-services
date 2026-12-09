package server

import (
	"context"
	"errors"
	"strings"
)

// An app is a did:dimo DID that publishes an app profile: the service
// #dimo_app (did-directory's app.ServiceID, of type app.ServiceType), whose
// endpoint is the app's name, with optional redirect URIs. A person signs in
// to an app with a challenge whose audience is the app's DID (see
// Handlers.Challenge). The profile is read with did-directory's own rules
// (app.ReadProfile).

// appDIDPrefix is the only DID method an app audience may have.
const appDIDPrefix = "did:dimo:"

// isAppDID is the syntactic check on an audience entry that is not on the
// static list: it may be an app only if it is a valid did:dimo DID. The
// directory decides whether it is one.
func isAppDID(s string) bool {
	return strings.HasPrefix(s, appDIDPrefix) && isDID(s)
}

// IsApp reports whether did's current document carries a valid app profile,
// by did-directory's rules: it has the #dimo_app service, the profile obeys
// the rules, and the document is not a controlled (car) DID's. A document with
// no profile, or one that breaks the rules, is not an app (false, nil). Other
// errors are the Directory's: ErrDIDNotFound, ErrDIDUnusable (including a
// document whose id is not did), or ErrDirectory when the directory did not
// answer.
func (v *Verifier) IsApp(ctx context.Context, did string) (bool, error) {
	p, err := v.Directory.AppProfile(ctx, did)
	switch {
	case errors.Is(err, ErrAppProfile):
		return false, nil
	case err != nil:
		return false, err
	}
	return p != nil, nil
}
