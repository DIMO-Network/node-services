package orgfeed

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
)

// Stream is the JetStream stream that carries org commits (design spec
// §11.2, spec 2026-12-02 §5).
const Stream = "ORG_COVERAGE"

// subjectRoot is the first token of every subject on Stream.
const subjectRoot = "coverage"

const didPrefix = "did:dimo:"

var (
	// hostToken is a host ID: one lower-case subject token. A host's NATS
	// account may publish only under coverage.<host>.>, so the ID must not
	// widen that with a wildcard or a dot.
	hostToken = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	// orgToken is the identifier of a did:dimo, which is lower-case base32 for
	// every derived DID.
	orgToken = regexp.MustCompile(`^[a-z0-9-]+$`)
	// collectionToken is one dotted segment of an NSID.
	collectionToken = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
)

// Subject is the subject host publishes c under:
// coverage.<host>.<org identifier>.<collection>. The host comes first so that
// a host's NATS account can be held to its own commits (HostSubjects), and a
// follower of one org reads it from whichever host serves it (OrgSubjects).
func Subject(host string, c *repo.Committed) (string, error) {
	h, err := HostSubjects(host)
	if err != nil {
		return "", err
	}
	o, err := orgID(c.DID)
	if err != nil {
		return "", err
	}
	for _, seg := range strings.Split(c.Collection, ".") {
		if !collectionToken.MatchString(seg) {
			return "", fmt.Errorf("collection %q cannot be a subject", c.Collection)
		}
	}
	return strings.TrimSuffix(h, ">") + o + "." + c.Collection, nil
}

// HostSubjects is every subject host publishes under: the filter for one
// host's commits, and the publish permission of its NATS account.
func HostSubjects(host string) (string, error) {
	if !hostToken.MatchString(host) {
		return "", fmt.Errorf("host ID %q must be 1 to 64 of a-z, 0-9 and -", host)
	}
	return subjectRoot + "." + host + ".>", nil
}

// OrgSubjects is every subject org's commits are published under, by any host.
func OrgSubjects(org string) (string, error) {
	o, err := orgID(org)
	if err != nil {
		return "", err
	}
	return subjectRoot + ".*." + o + ".>", nil
}

// SubjectOrg is the org a subject on Stream names.
func SubjectOrg(subject string) (string, error) {
	parts := strings.SplitN(subject, ".", 4)
	if len(parts) != 4 || parts[0] != subjectRoot || !hostToken.MatchString(parts[1]) || !orgToken.MatchString(parts[2]) {
		return "", fmt.Errorf("subject %q is not coverage.<host>.<org>.<collection>", subject)
	}
	return didPrefix + parts[2], nil
}

// MsgID is the JetStream message ID of c: its CID, so a commit republished
// within the stream's duplicate window is stored once. It is not the org and
// seq: anyone who may publish could then send a forgery under the ID of an
// org's next commit, and the stream would drop the genuine one as a
// duplicate. A CID is taken only by the commit it names, and nobody can know
// it before the org has signed.
func MsgID(c *repo.Committed) string {
	if c.CID != "" {
		return c.CID
	}
	cid, err := c.Commit.CID()
	if err != nil {
		return ""
	}
	return cid
}

func orgID(did string) (string, error) {
	id, ok := strings.CutPrefix(did, didPrefix)
	if !ok || !orgToken.MatchString(id) {
		return "", fmt.Errorf("org %q is not a did:dimo whose identifier can be a subject token", did)
	}
	return id, nil
}
