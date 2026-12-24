package orghost

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
)

// endsSooner is whether record is the live one but for an earlier end: a custody leg
// or a membership that is over, or a grant or role that lasts or reaches less long.
// Such a write only takes access back.
func endsSooner(collection string, live, record json.RawMessage) bool {
	switch collection {
	case delegation.CollectionCustody:
		var was, is delegation.CustodyPeriod
		if json.Unmarshal(live, &was) != nil || json.Unmarshal(record, &is) != nil {
			return false
		}
		return sooner(&was.Until, is.Until) && same(was, is)
	case delegation.CollectionTagMembership:
		var was, is delegation.MembershipRecord
		if json.Unmarshal(live, &was) != nil || json.Unmarshal(record, &is) != nil {
			return false
		}
		return sooner(&was.LeftAt, is.LeftAt) && same(was, is)
	case delegation.CollectionDelegation, delegation.CollectionRole:
		was, err := odrl.Decode(live)
		if err != nil {
			return false
		}
		is, err := odrl.Decode(record)
		if err != nil {
			return false
		}
		validity, data := sooner(&was.Validity.To, is.Validity.To), sooner(&was.DataWindow.To, is.DataWindow.To)
		was.CreatedAt = is.CreatedAt
		return (validity || data) && same(was, is)
	default:
		return false
	}
}

// sooner is whether is comes before was, nil being never, and then makes was the same.
func sooner(was **time.Time, is *time.Time) bool {
	if is == nil || *was != nil && !is.Before(**was) {
		return false
	}
	*was = is
	return true
}

func same(a, b any) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	return err == nil && bytes.Equal(x, y)
}

// isOver is whether record says that a custody leg or a membership has an end.
func isOver(collection string, record json.RawMessage) bool {
	var end struct{ Until, LeftAt *time.Time }
	switch collection {
	case delegation.CollectionCustody, delegation.CollectionTagMembership:
		return json.Unmarshal(record, &end) == nil && (end.Until != nil || end.LeftAt != nil)
	}
	return false
}
