package handlers

import (
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
)

// errOf drops the record AppendAfter returns, for tests that check only its
// error.
func errOf(_ *store.OperationRecord, err error) error { return err }

// classical is a request to append op, which a classical key signed, for a test
// that writes to the store without the checks.
func classical(d, head, cid string, op *did.Operation) store.AppendRequest {
	return store.AppendRequest{DID: d, ExpectedHead: head, CID: cid, Op: op, Class: did.SignerClassical}
}
