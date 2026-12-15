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
	"regexp"
	"slices"
	"strconv"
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

// ValidateRedirectURI returns nil for a valid redirect URI. The grammar is
// strict, not "whatever url.Parse accepts", because the login compares the
// string exactly and a browser then navigates to it, so a registered URI must
// be one a browser accepts, and one whose scheme and host it never rewrites. (A
// browser may still drop a default port, resolve dot segments, add '/' to an
// empty path, or percent-encode ' in the query; the login compares the raw
// string the app sends with the published one, so none of that matters.)
//
//		<scheme>://<host>[:<port>][<path>][?<query>]
//
//	  - 1 to 512 bytes, no fragment, no userinfo.
//	  - scheme is https, or http only when the host is localhost, 127.0.0.1 or
//	    [::1]; lower case.
//	  - host is a lower-case DNS name (labels of [a-z0-9-], 1 to 63 characters,
//	    not starting or ending with '-', 1 to 253 characters in all, no empty
//	    label, no trailing dot, last label neither all digits nor 0x followed
//	    by zero or more hex digits, since a browser reads such a host as
//	    IPv4), or an IPv4 address (four decimal octets 0 to 255, no leading
//	    zeros), or exactly [::1].
//	  - port is 1 to 5 digits, no leading zero, 1 to 65535.
//	  - path is empty, or '/' then characters from A-Z a-z 0-9 - . _ ~ ! $ & ' (
//	    ) * + , ; = : @ / or %HH.
//	  - query is '?' then the path characters plus '?', or %HH.
//
// An xn-- label is not checked for valid Punycode: a browser refuses an
// invalid one, so such a URI can be registered but never used, which fails
// closed. A non-ASCII host or path is written in its escaped form. The SDK's
// validateRedirectUri applies the same rule; testdata/redirect_uris.json is
// the vector file both run.
func ValidateRedirectURI(uri string) error {
	if len(uri) == 0 || len(uri) > MaxRedirectURIBytes {
		return fmt.Errorf("redirect URI must be 1 to %d bytes, got %d", MaxRedirectURIBytes, len(uri))
	}
	var rest string
	var plain bool
	switch {
	case strings.HasPrefix(uri, "https://"):
		rest = uri[len("https://"):]
	case strings.HasPrefix(uri, "http://"):
		rest, plain = uri[len("http://"):], true
	default:
		return errors.New("redirect URI scheme must be lower-case https (or http on localhost, 127.0.0.1 or [::1]) followed by ://")
	}
	// The authority ends at the first '/' or '?'. Anything else that does not
	// belong in a host (a '#', '@', '\\', a space) fails the host check.
	end := strings.IndexAny(rest, "/?")
	if end < 0 {
		end = len(rest)
	}
	authority, tail := rest[:end], rest[end:]

	host, port, hasPort := authority, "", false
	if strings.HasPrefix(authority, "[") {
		i := strings.Index(authority, "]")
		if i < 0 {
			return errors.New("redirect URI host has an unclosed '['")
		}
		host = authority[:i+1]
		after := authority[i+1:]
		if after != "" {
			if after[0] != ':' {
				return errors.New("redirect URI host must be followed by a port or a path")
			}
			port, hasPort = after[1:], true
		}
	} else if i := strings.IndexByte(authority, ':'); i >= 0 {
		host, port, hasPort = authority[:i], authority[i+1:], true
	}
	if err := validateRedirectHost(host); err != nil {
		return err
	}
	if plain && host != "localhost" && host != "127.0.0.1" && host != "[::1]" {
		return errors.New("redirect URI may use http only on localhost, 127.0.0.1 or [::1]")
	}
	if hasPort {
		if err := validateRedirectPort(port); err != nil {
			return err
		}
	}
	return validateRedirectTail(tail)
}

func validateRedirectHost(host string) error {
	switch {
	case host == "":
		return errors.New("redirect URI must have a host")
	case host == "[::1]":
		return nil
	case strings.HasPrefix(host, "["):
		return errors.New("redirect URI may use only [::1] as an IPv6 host")
	case len(host) > 253:
		return errors.New("redirect URI host must be at most 253 characters")
	}
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	for _, l := range labels {
		if l == "" {
			return errors.New("redirect URI host must not have an empty label or a trailing dot")
		}
		if len(l) > 63 {
			return errors.New("redirect URI host labels must be at most 63 characters")
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return errors.New("redirect URI host labels must not start or end with '-'")
		}
		for i := 0; i < len(l); i++ {
			if c := l[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return errors.New("redirect URI host must be lower-case letters, digits, '-' and '.' only")
			}
		}
	}
	if isHexNumber(last) {
		return errors.New("redirect URI host's last label must not be 0x followed by hex digits: a browser reads it as an IPv4 address")
	}
	if !allDigits(last) {
		return nil
	}
	// A numeric last label makes the host an IPv4 address.
	if len(labels) != 4 {
		return errors.New("redirect URI host must be a DNS name, a dotted IPv4 address or [::1]")
	}
	for _, l := range labels {
		if !allDigits(l) || len(l) > 3 || (len(l) > 1 && l[0] == '0') {
			return errors.New("redirect URI IPv4 host must be four decimal octets with no leading zeros")
		}
		if n, _ := strconv.Atoi(l); n > 255 {
			return errors.New("redirect URI IPv4 octets must be 0 to 255")
		}
	}
	return nil
}

// isHexNumber reports whether a lower-case label is 0x followed by zero or
// more hex digits, which a browser's "ends in a number" check takes for IPv4.
func isHexNumber(l string) bool {
	if !strings.HasPrefix(l, "0x") {
		return false
	}
	for i := 2; i < len(l); i++ {
		if c := l[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func validateRedirectPort(port string) error {
	if !allDigits(port) || len(port) > 5 || port[0] == '0' {
		return errors.New("redirect URI port must be 1 to 5 digits with no leading zero")
	}
	if n, _ := strconv.Atoi(port); n > 65535 {
		return errors.New("redirect URI port must be 1 to 65535")
	}
	return nil
}

// validateRedirectTail checks the path and query: tail is empty, or starts
// with '/' or '?'. A '#' is no allowed character, and gets its own message.
func validateRedirectTail(tail string) error {
	inQuery := false
	for i := 0; i < len(tail); i++ {
		c := tail[i]
		switch {
		case c == '#':
			return errors.New("redirect URI must not contain a fragment")
		case c == '?' && !inQuery:
			inQuery = true
		case c == '?' && inQuery:
		case c == '%':
			if i+2 >= len(tail) || !isHex(tail[i+1]) || !isHex(tail[i+2]) {
				return errors.New("redirect URI has a '%' that is not followed by two hex digits")
			}
			i += 2
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			strings.IndexByte("-._~!$&'()*+,;=:@/", c) >= 0:
		default:
			return errors.New("redirect URI path or query has a character that is not allowed; escape it as %HH")
		}
	}
	return nil
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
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
