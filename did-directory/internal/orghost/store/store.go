// Package store persists org repositories for the org host: the orgs it serves,
// their sealed signing keys, their commit logs and the current head of every
// record key. It mirrors internal/store: one interface, a Postgres
// implementation and an in-memory one that is the default without a database.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
)

// targetInherit is the target of a delegation that covers what its basis does.
const targetInherit = odrl.Prefix + "inherit"

const (
	collectionDelegation = "network.dimo.delegation"
	collectionRole       = "network.dimo.org.role"
)

const collectionVehicleControl = "network.dimo.org.vehicleControl"

// openedCommitment is the control commitment that record, a version of a
// vehicleControl record of org, opens for org, and empty when it opens none.
func openedCommitment(org string, record []byte) string {
	var o control.Opening
	if json.Unmarshal(record, &o) != nil || o.Controller != org {
		return ""
	}
	commitment, err := control.Commit(o)
	if err != nil {
		return ""
	}
	return commitment
}

// TestDatabaseURLEnv names the Postgres database the org host's tests run
// against. Without it, which CI refuses, the Postgres cases are skipped and only
// the memory store runs.
const TestDatabaseURLEnv = "ORG_HOST_TEST_DATABASE_URL"

var (
	// ErrNotFound is returned for an org, record or commit that does not exist.
	ErrNotFound = errors.New("not found")
	// ErrOrgExists is returned by CreateOrg for an org already on this host.
	ErrOrgExists = errors.New("org already exists")
	// ErrOrgKey is returned by CreateOrg for an org without exactly one of a
	// sealed key and a KMS key.
	ErrOrgKey = errors.New("an org needs exactly one of a sealed key and a KMS key")
	// ErrHeadChanged is returned by AppendAfter when another writer moved the
	// org's log head between the caller reading it and the append.
	ErrHeadChanged = errors.New("repository head changed")
)

// IsNotFound reports whether err is ErrNotFound.
func IsNotFound(err error) bool { return errors.Is(err, ErrNotFound) }

// IsHeadChanged reports whether err is a lost append race.
func IsHeadChanged(err error) bool { return errors.Is(err, ErrHeadChanged) }

// Org is an org served by this host.
type Org struct {
	DID string
	// KeyEnc is the org's #dimo_org private key, sealed by the host's master key.
	// The store never sees it in the clear. Empty for an org whose key lives in
	// KMS.
	KeyEnc []byte
	// KeyRef is the ARN of the org's #dimo_org key in KMS. Exactly one of KeyEnc
	// and KeyRef is set.
	KeyRef    string
	CreatedAt time.Time
}

// checkKey is the rule every store applies on CreateOrg: exactly one key.
func (o *Org) checkKey() error {
	if (len(o.KeyEnc) > 0) == (o.KeyRef != "") {
		return ErrOrgKey
	}
	return nil
}

// Head is the position of an org's log: its last commit, or the zero Head for
// an org with no commits yet.
type Head struct {
	Seq int64
	CID string
	Rev string
}

// Tombstone marks a revoked record: the commit that revoked it and who wrote it.
type Tombstone struct {
	At  time.Time `json:"at"`
	By  string    `json:"by"`
	Seq int64     `json:"seq"`
	CID string    `json:"cid"`
}

// Stored is the current state of one record key: the record as last created or
// updated, the commit that did it, and the tombstone if it has since been
// revoked. A tombstoned record keeps its last body, since disputes need to see
// what existed (spec §6.2).
type Stored struct {
	URI         string          `json:"uri"`
	Collection  string          `json:"collection"`
	RKey        string          `json:"rkey"`
	Record      json.RawMessage `json:"record"`
	Seq         int64           `json:"seq"`
	CID         string          `json:"cid"`
	Rev         string          `json:"rev"`
	CommittedBy string          `json:"committedBy"`
	ApprovedBy  []string        `json:"approvedBy,omitempty"`
	CommittedAt time.Time       `json:"committedAt"`
	Tombstone   *Tombstone      `json:"tombstone,omitempty"`
}

// Live reports whether the record has not been tombstoned.
func (s *Stored) Live() bool { return s.Tombstone == nil }

// PendingPlace is where a list of pending writes goes on: after the one that is there.
type PendingPlace struct {
	CreatedAt time.Time
	ID        string
}

// Pending is a write that needs a second approval before it is committed
// (plan §3.2 step 4): the record as the author sent it, who sent it, and why
// it stopped here. It is not in the log; approving it is what commits it.
type Pending struct {
	ID          string          `json:"id"`
	Org         string          `json:"org"`
	Collection  string          `json:"collection"`
	RKey        string          `json:"rkey"`
	Record      json.RawMessage `json:"record"`
	CommittedBy string          `json:"committedBy"`
	Reasons     []string        `json:"reasons"`
	CreatedAt   time.Time       `json:"createdAt"`
}

// Party kinds, as the party table stores them.
const (
	KindPerson = "person"
	KindOrg    = "org"
)

// Party is the DIMO-administered policy attributes of a DID (plan §1 decision
// E): what kind of principal it is and whether it is an attested commercial
// operator. It is a host-level table rather than a record, because it is
// DIMO's say-so and not the org's.
type Party struct {
	DID      string    `json:"did"`
	Kind     string    `json:"kind"`
	Operator bool      `json:"operator"`
	SetAt    time.Time `json:"setAt"`
}

// Link is where a delegation hangs in a chain: it is in Org's repository and has
// Basis among its bases, or none when Basis is empty.
type Link struct{ Org, Basis string }

// GrantQuery asks for the delegations at some links of the chains over a vehicle.
// It gets those that may cover the vehicle: by its name, by a tag of their org
// that any version of a live membership puts it in, or by inheriting. It does not
// get what nothing can come of at At or after: a grant that a principal its
// revocableBy names has tombstoned, or one that expired over a day before. All
// else is the caller's to judge.
type GrantQuery struct {
	Vehicle string
	At      time.Time
	Links   []Link
	// Member asks for the grants to it, or to an org that ever gave it a role, and
	// for those that may be passed on. Without it, the query is for those that hold
	// something exclusively, and those that let others.
	Member string
	// Limit is how many there may be, and how many tags with a grant over them that
	// have the vehicle in them. When there are more the answer is ErrTooMany.
	Limit int
}

// Store persists org repositories.
type Store interface {
	// CreateOrg registers an org on this host with its sealed signing key.
	CreateOrg(ctx context.Context, org Org) error
	// HasLocalOrgs reports whether any org's key is sealed under the host master
	// key, which a host needs MASTER_KEY to use.
	HasLocalOrgs(ctx context.Context) (bool, error)
	// AnyKMSKeyRef returns the KMS key of some org on this host, or "" when no
	// org's key is in KMS: a host needs a KMS client exactly when it has one.
	AnyKMSKeyRef(ctx context.Context) (string, error)
	// GetOrg returns an org, or ErrNotFound.
	GetOrg(ctx context.Context, did string) (*Org, error)
	// CountOrgsSince counts the orgs created after since, on this host and
	// every replica sharing its database: the register daily cap.
	CountOrgsSince(ctx context.Context, since time.Time) (int, error)

	// OrgDIDs returns the DID of every org on this host.
	OrgDIDs(ctx context.Context) ([]string, error)
	// PublishedSeq returns how far the org's log has been published to the
	// commit feed (spec 2026-12-02 §5): every commit up to it is on the stream.
	// ErrNotFound for an org not on this host.
	PublishedSeq(ctx context.Context, org string) (int64, error)
	// SetPublishedSeq records that the org's log is published up to seq. It
	// never moves backwards, since replicas publish concurrently.
	SetPublishedSeq(ctx context.Context, org string, seq int64) error

	// Head returns the org's log head, or ErrNotFound for an org not on this host.
	Head(ctx context.Context, org string) (Head, error)

	// AppendAfter atomically appends a signed commit to the org's log, but only
	// if the head is still expectedHead. It returns ErrHeadChanged if another
	// writer got there first. The caller signs the commit before calling, so seq
	// and prev are inside the signature; the head check is what makes them true.
	// Several commits append together or not at all: they must follow each
	// other, the first following expectedHead.
	AppendAfter(ctx context.Context, expectedHead Head, commits ...repo.Committed) error

	// Current returns the state of a record key, tombstoned or not, or ErrNotFound
	// if nothing was ever committed under it.
	Current(ctx context.Context, org, collection, rkey string) (*Stored, error)
	// List returns live records in a collection ordered by record key, starting
	// after afterRKey: a page of at most limit and MaxPageBytes. Only an empty one
	// is the end.
	List(ctx context.Context, org, collection, afterRKey string, limit int) ([]Stored, error)
	// Commits returns the org's commits with seq greater than afterSeq, in order,
	// a page like List's.
	Commits(ctx context.Context, org string, afterSeq int64, limit int) ([]repo.Committed, error)
	// KeyCommits returns every commit to one record key, creates, updates and
	// tombstones, in seq order: its history, which repo.Versions splits into
	// versions. An org not on this host is ErrNotFound; a key never written
	// has no commits.
	KeyCommits(ctx context.Context, org, collection, rkey string) ([]repo.Committed, error)
	// KeySize is how many commits a record key has, and how large their records are
	// together.
	KeySize(ctx context.Context, org, collection, rkey string) (versions int, bytes int64, err error)

	// The resolver queries (plan §3.3) read the current view of records. Each
	// returns live records only unless it says otherwise, ordered by seq.

	// Memberships returns org's live tagMembership records for tag and vehicle.
	Memberships(ctx context.Context, org, tag, vehicle string) ([]Stored, error)
	// TagSize counts the distinct vehicles with a live membership interval in
	// org's tag that contains at.
	TagSize(ctx context.Context, org, tag string, at time.Time) (int, error)
	// Custody returns org's live custody records for vehicle and holder.
	Custody(ctx context.Context, org, vehicle, holder string) ([]Stored, error)
	// Delegations and roles are stored as ODRL policies (spec §5), so the
	// lookups below read the policy's own terms: assignee for to, the single
	// permission's target for covers, and the profile's dimo:basis and
	// dimo:exclusive.

	// Roles returns org's role records addressed to member, tombstoned ones
	// included: the evaluator decides for itself whether a tombstone counts.
	Roles(ctx context.Context, org, member string) ([]Stored, error)
	// Assigned returns the records in collection, from every repository on
	// this host, addressed to assignee, tombstoned ones included, ordered by
	// org and seq. It is how a caller finds what it holds without knowing
	// which orgs to ask. It returns a page of those after a place, and whether there
	// are more.
	Assigned(ctx context.Context, collection, assignee string, after Place) ([]Stored, bool, error)
	// AssignedOver is Assigned for delegations, less those that name another
	// vehicle outright: what is left names vehicle, a tag, or inherits. An
	// ingest relay holds one grant per car, and din asks about each car every
	// minute, so evaluating every grant for every car grows with the square.
	AssignedOver(ctx context.Context, assignee, vehicle string, after Place) ([]Stored, bool, error)

	// AssignedBy returns the delegations by org to assignee that may cover vehicle,
	// tombstoned ones included.
	AssignedBy(ctx context.Context, assignee, vehicle, org string) ([]Stored, error)

	// Anybody may write records about any vehicle into their own repository, so a
	// lookup of a vehicle across all of them costs what strangers make it cost. An
	// authorization starts from Controllers and follows GrantsUnder, and reads
	// nobody else's.

	// Controllers returns, by commitment, the org that opened it in a version of
	// its vehicleControl record for vehicle, whichever code stored that version.
	Controllers(ctx context.Context, vehicle string, commitments []string) (map[string]string, error)
	// ActingFor returns those of orgs that ever gave member a role.
	ActingFor(ctx context.Context, member string, orgs []string) ([]string, error)
	// GrantsUnder returns the delegations that q asks for, by org and seq.
	GrantsUnder(ctx context.Context, q GrantQuery) ([]Stored, error)

	// DelegationsOver returns org's live delegation records whose target is
	// target, a tag or a vehicle. Over a tag, they are the records a membership
	// in the tag widens.
	DelegationsOver(ctx context.Context, org, target string) ([]Stored, error)
	// VehicleTags returns the tags in org that vehicle has a live membership
	// record in, current or ended, sorted.
	VehicleTags(ctx context.Context, org, vehicle string) ([]string, error)
	// TagVehicles returns the vehicles with a live membership record in org's
	// tag, current or ended, sorted: the cars a delegation over the tag may
	// reach. Whether one does is the evaluator's call.
	TagVehicles(ctx context.Context, org, tag string) ([]string, error)
	// DelegationsWithBasis returns org's live delegation records whose basis names
	// uri. With org the recipient of uri these are its direct descendants (spec
	// §9.3): nobody else can pass it on. None for an org this host doesn't have.
	DelegationsWithBasis(ctx context.Context, org, uri string) ([]Stored, error)
	// Authored returns org's live records whose current version was committed
	// by member after since, ordered by seq.
	Authored(ctx context.Context, org, member string, since time.Time, after int64) (_ []Stored, more bool, err error)

	// AddPending stores a write awaiting approval.
	AddPending(ctx context.Context, p Pending) error
	// GetPending returns one pending write, or ErrNotFound.
	GetPending(ctx context.Context, org, id string) (*Pending, error)
	// ListPending returns org's pending writes, oldest first, after the one at after.
	ListPending(ctx context.Context, org string, after PendingPlace) (_ []Pending, more bool, err error)
	// DeletePending removes a pending write, or returns ErrNotFound. It is
	// called once the write is committed or withdrawn.
	DeletePending(ctx context.Context, org, id string) error

	// SetParty records or replaces a DID's party attributes.
	SetParty(ctx context.Context, p Party) error
	// GetParty returns a DID's party attributes, or ErrNotFound.
	GetParty(ctx context.Context, did string) (*Party, error)

	// Ping checks that the store can be reached.
	Ping(ctx context.Context) error
	// Close closes the store.
	Close() error
}

// chained checks that commits follow head and each other, all in one org: the
// shape AppendAfter appends.
func chained(head Head, commits []repo.Committed) error {
	prev := head
	for i := range commits {
		c := &commits[i]
		if c.DID != commits[0].DID {
			return fmt.Errorf("commit %d is for %s, not %s", i, c.DID, commits[0].DID)
		}
		if c.Seq != prev.Seq+1 || c.Prev != prev.CID {
			return fmt.Errorf("commit %d (seq %d) does not follow seq %d", i, c.Seq, prev.Seq)
		}
		prev = Head{Seq: c.Seq, CID: c.CID, Rev: c.Rev}
	}
	return nil
}
