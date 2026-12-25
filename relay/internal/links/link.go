// Package links is which vehicle goes to which node, and why: the connections
// people made, joined with the node address each vehicle's DID document
// publishes. A vehicle is sent only while both name the same node.
package links

import (
	"regexp"
	"time"

	"github.com/DIMO-Network/node-services/relay/internal/nodes"
)

// State is whether a link is on.
type State string

// States.
const (
	Linked  State = "linked"
	Stopped State = "stopped"
)

// Why a link is stopped.
const (
	OwnerChanged   = "owner-changed"
	NoGrant        = "no-grant"
	NodeGone       = "node-gone"
	VehicleDeleted = "vehicle-deleted"
)

// Link is one vehicle's connection.
type Link struct {
	TokenID    uint64
	VehicleDID string
	// NodeID is the node whose connect code was shown.
	NodeID string
	// Address is the last dimo_storage endpoint read from the directory, ""
	// for none, or for one that is not exactly https:// and a hostname.
	Address    string
	AddressAt  time.Time
	Version    int64
	Controller string // DID
	Owner      string // the NFT owner's address, lower case
	State      State
	Reason     string
	LinkedAt   time.Time
	// ConnectedAt is when it was last connected, also if that changed nothing.
	ConnectedAt time.Time
	CreatedAt   time.Time
	LastSentAt  *time.Time
	// RefusedSince is since when the org host finds no grant, or couldn't say for too
	// long. Nil while there is one.
	RefusedSince *time.Time
}

// Sendable says whether l's vehicle goes to node now. Everything that decides
// where data goes asks this, and nothing else.
func Sendable(l Link, node nodes.Info) bool {
	return l.State != Stopped && l.RefusedSince == nil && node.ID != "" && l.NodeID == node.ID && l.Address == node.Address()
}

// Since is when l's choice was complete: nothing produced before it is sent.
func (l Link) Since() time.Time {
	if l.AddressAt.After(l.LinkedAt) {
		return l.AddressAt
	}
	return l.LinkedAt
}

var didPattern = regexp.MustCompile(`^did:dimo:[a-z2-7]{24}$`)

// ValidDID is whether s is a did:dimo, which a placeholder is not.
func ValidDID(s string) bool { return didPattern.MatchString(s) }

// StorageServiceID and StorageServiceType name the service of a vehicle's DID
// document that publishes the node it uses.
const (
	StorageServiceID   = "dimo_storage"
	StorageServiceType = "DimoStorageNode"
)

// PublishedAddress is what a document's dimo_storage service means: the
// endpoint, or "" unless it is one this relay understands exactly.
func PublishedAddress(serviceType, endpoint string) string {
	if serviceType != StorageServiceType || nodes.HostOf(endpoint) == "" {
		return ""
	}
	return endpoint
}

// Shown is the state the API reports for l: sending, waiting-address,
// elsewhere, or stopped with a reason.
func Shown(l Link, node nodes.Info, known bool) (state, reason string) {
	switch {
	case l.State == Stopped:
		return "stopped", l.Reason
	case !known:
		return "stopped", NodeGone
	case l.RefusedSince != nil:
		return "stopped", NoGrant
	case Sendable(l, node):
		return "sending", ""
	case l.Address == "":
		return "waiting-address", ""
	default:
		return "elsewhere", ""
	}
}
