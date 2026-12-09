// Package app is the profile an app publishes in its own DID document: its
// name and the redirect URIs it signs people in to. The directory enforces
// these rules on every new operation it accepts (not on stored history a
// mirror replays), and a service that reads a profile (the login) uses the
// same checks when it reads one.
//
// The profile is carried in the DID's services:
//
//	"dimo_app":        {"type": "DimoApp",         "endpoint": "<name>"}
//	"dimo_redirect_1": {"type": "DimoRedirectUri", "endpoint": "<uri>"}
//	...
//	"dimo_redirect_10"
//
// The package depends on nothing in this module, so the directory's own
// validation can import it.
package app

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// ServiceID is the service id of the app's name.
	ServiceID = "dimo_app"
	// ServiceType is the type of the #dimo_app service.
	ServiceType = "DimoApp"
	// RedirectServiceType is the type of every redirect URI service.
	RedirectServiceType = "DimoRedirectUri"
	// MaxRedirectURIs is how many redirect URIs an app may publish.
	MaxRedirectURIs = 10

	// MaxNameRunes bounds the name, in Unicode code points.
	MaxNameRunes = 64
	// MaxMarkRun is how many marks (Unicode category M) may follow one
	// another in a name.
	MaxMarkRun = 4
	// MaxRedirectURIBytes bounds a redirect URI.
	MaxRedirectURIBytes = 512
)

// redirectIDPattern is the id of a redirect service: dimo_redirect_1 to
// dimo_redirect_10, no leading zeros.
var redirectIDPattern = regexp.MustCompile(`^dimo_redirect_([1-9]|10)$`)

// RedirectServiceID is the service id of the n-th redirect URI, n from 1.
func RedirectServiceID(n int) string { return fmt.Sprintf("dimo_redirect_%d", n) }

// IsRedirectServiceID reports whether id is one of dimo_redirect_1 to _10.
func IsRedirectServiceID(id string) bool { return redirectIDPattern.MatchString(id) }

// Service is one service of a DID, with its id as the operation's map key has
// it: no leading '#'.
type Service struct {
	ID       string
	Type     string
	Endpoint string
}

// Profile is an app's published name and redirect URIs. RedirectURIs are in
// the order of their ids, dimo_redirect_1 first.
type Profile struct {
	Name         string
	RedirectURIs []string
}

// blankFillers are code points that render as nothing but are not in a
// category the name rule refuses: the Hangul fillers (letters) and the blank
// Braille pattern (a symbol).
var blankFillers = [...]rune{0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800}

// ValidateAppName returns nil for a valid app name:
//   - valid UTF-8 of 1 to 64 code points, equal to its own trim;
//   - no code point of category Cc, Cf (which holds bidi overrides and
//     zero-width characters), Zl or Zp, and none of U+115F, U+1160, U+3164,
//     U+FFA0 or U+2800;
//   - at least one code point of a letter (L) or number (N) category;
//   - not starting with a mark (M), and at most 4 marks in a row.
//
// The SDK's validateAppName applies the same rules.
func ValidateAppName(name string) error {
	if !utf8.ValidString(name) {
		return errors.New("app name must be valid UTF-8")
	}
	n := utf8.RuneCountInString(name)
	if n < 1 || n > MaxNameRunes {
		return fmt.Errorf("app name must be 1 to %d characters, got %d", MaxNameRunes, n)
	}
	if strings.TrimSpace(name) != name {
		return errors.New("app name must not start or end with whitespace")
	}
	letterOrNumber, marks := false, 0
	for i, r := range name {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return fmt.Errorf("app name must not contain the control or format character U+%04X", r)
		}
		if slices.Contains(blankFillers[:], r) {
			return fmt.Errorf("app name must not contain the blank filler U+%04X", r)
		}
		if unicode.IsMark(r) {
			if i == 0 {
				return errors.New("app name must not start with a combining mark")
			}
			if marks++; marks > MaxMarkRun {
				return fmt.Errorf("app name must not have more than %d combining marks in a row", MaxMarkRun)
			}
		} else {
			marks = 0
		}
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			letterOrNumber = true
		}
	}
	if !letterOrNumber {
		return errors.New("app name must contain a letter or a number")
	}
	return nil
}

// ValidateRedirectURI returns nil for a valid redirect URI: an absolute URL
// with a host, scheme https (or http when the host is exactly localhost,
// 127.0.0.1 or [::1]), no userinfo, no '#', at most 512 bytes. The login
// compares the string exactly, so nothing is normalized: the scheme must be
// written in lower case, and the URI is printable ASCII (a non-ASCII host or
// path is written in its escaped form).
func ValidateRedirectURI(uri string) error {
	if len(uri) == 0 || len(uri) > MaxRedirectURIBytes {
		return fmt.Errorf("redirect URI must be 1 to %d bytes, got %d", MaxRedirectURIBytes, len(uri))
	}
	for i := 0; i < len(uri); i++ {
		if c := uri[i]; c <= 0x20 || c >= 0x7f || c == '\\' {
			return errors.New("redirect URI must be printable ASCII with no space or backslash")
		}
	}
	if strings.Contains(uri, "#") {
		return errors.New("redirect URI must not contain a fragment")
	}
	var plain bool
	switch {
	case strings.HasPrefix(uri, "https://"):
	case strings.HasPrefix(uri, "http://"):
		plain = true
	default:
		return errors.New("redirect URI must be an absolute https URL (or http on localhost, 127.0.0.1 or [::1])")
	}
	u, err := url.Parse(uri)
	if err != nil {
		return fmt.Errorf("redirect URI does not parse: %w", err)
	}
	if u.User != nil {
		return errors.New("redirect URI must not have userinfo")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("redirect URI must have a host")
	}
	if plain && host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return errors.New("redirect URI may use http only on localhost, 127.0.0.1 or [::1]")
	}
	return nil
}

// ValidateServices checks the app services among services against the
// document rules and returns nil when there are none or all hold: the id
// dimo_app is the type DimoApp and the other way round, the ids dimo_redirect_1
// to _10 are the type DimoRedirectUri and the other way round, every name and
// redirect URI is valid, the redirect URIs are distinct, and a redirect needs
// dimo_app. A DID with a control commitment (controlled) may carry none.
func ValidateServices(services []Service, controlled bool) error {
	var name *Service
	var redirects []Service
	for i := range services {
		s := services[i]
		isApp := s.ID == ServiceID
		isRedirect := IsRedirectServiceID(s.ID)
		switch {
		case isApp != (s.Type == ServiceType):
			return fmt.Errorf("service %q: the id %s and the type %s go together", s.ID, ServiceID, ServiceType)
		case isRedirect != (s.Type == RedirectServiceType):
			return fmt.Errorf("service %q: the ids dimo_redirect_1 to dimo_redirect_%d and the type %s go together", s.ID, MaxRedirectURIs, RedirectServiceType)
		case isApp:
			name = &services[i]
		case isRedirect:
			redirects = append(redirects, s)
		}
	}
	if name == nil && len(redirects) == 0 {
		return nil
	}
	if controlled {
		return errors.New("a controlled DID cannot carry an app profile")
	}
	if name == nil {
		return fmt.Errorf("a redirect URI needs the %s service", ServiceID)
	}
	if err := ValidateAppName(name.Endpoint); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(redirects))
	for _, r := range redirects {
		if err := ValidateRedirectURI(r.Endpoint); err != nil {
			return fmt.Errorf("service %q: %w", r.ID, err)
		}
		if _, dup := seen[r.Endpoint]; dup {
			return fmt.Errorf("service %q: duplicate redirect URI", r.ID)
		}
		seen[r.Endpoint] = struct{}{}
	}
	return nil
}

// ReadProfile returns the profile services carry: nil when there is no
// dimo_app service, an error when a profile is present and breaks the rules,
// when any service id appears twice, or when the DID is controlled (a car,
// whose resolved document has dimoControl), which may carry no profile. A
// service id may carry a leading '#', as in a resolved document. The SDK's
// appProfile reads the same way.
func ReadProfile(services []Service, controlled bool) (*Profile, error) {
	clean := make([]Service, len(services))
	for i, s := range services {
		s.ID = strings.TrimPrefix(s.ID, "#")
		clean[i] = s
	}
	if !slices.ContainsFunc(clean, func(s Service) bool { return s.ID == ServiceID }) {
		return nil, nil
	}
	ids := make(map[string]struct{}, len(clean))
	for _, s := range clean {
		if _, dup := ids[s.ID]; dup {
			return nil, fmt.Errorf("service %q is listed twice", s.ID)
		}
		ids[s.ID] = struct{}{}
	}
	if err := ValidateServices(clean, controlled); err != nil {
		return nil, err
	}
	byID := map[string]string{}
	for _, s := range clean {
		byID[s.ID] = s.Endpoint
	}
	p := &Profile{Name: byID[ServiceID], RedirectURIs: []string{}}
	for n := 1; n <= MaxRedirectURIs; n++ {
		if uri, ok := byID[RedirectServiceID(n)]; ok {
			p.RedirectURIs = append(p.RedirectURIs, uri)
		}
	}
	return p, nil
}
