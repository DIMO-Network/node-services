package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/require"
)

// The store does not verify an operation's signature, so the operations here are
// only as whole as it needs: an alg that goes with the signer class, and a sig in
// canonical base64url.

func signedBy(alg string, op did.Operation) *did.Operation {
	op.Alg, op.Sig = alg, "AAAA"
	if op.Type == "" {
		op.Type = did.OpTypeCreate
	}
	return &op
}

func classical() *did.Operation { return signedBy(didkey.AlgES256, did.Operation{}) }

// locked leaves its DID with a post-quantum rotation key, which signed it.
func locked(fx *storetest.Fixture) *did.Operation {
	return signedBy(didkey.AlgMLDSA65, did.Operation{RotationKeys: []string{fx.Receipt2.DIDKey()}})
}

// request appends op after head. The class is the one op's alg allows.
func request(d, head, cid string, op *did.Operation) store.AppendRequest {
	class := did.SignerClassical
	if op.Alg == didkey.AlgMLDSA65 || op.Alg == didkey.AlgMLDSA87 {
		class = did.SignerPQ
	}
	return store.AppendRequest{DID: d, ExpectedHead: head, CID: cid, Op: op, Class: class}
}

// genesis is a request for the first operation of the DID named after i.
func genesis(i int) store.AppendRequest {
	d := fmt.Sprintf("did:dimo:%024d", i)
	return request(d, "", fmt.Sprintf("cid-%d", i), classical())
}

func write(t *testing.T, st store.Store, req store.AppendRequest) *store.OperationRecord {
	t.Helper()
	rec, err := st.AppendAfter(context.Background(), req)
	require.NoError(t, err)
	return rec
}

// apply applies a new entry of the fixture's chain.
func apply(t *testing.T, st store.Store, e did.SignedEntry) *store.EntryRecord {
	t.Helper()
	rec, err := st.ApplyEntry(context.Background(), e, false)
	require.NoError(t, err)
	return rec
}

func headSeq(t *testing.T, st store.Store) int64 {
	t.Helper()
	seq, err := st.HeadSeq(context.Background())
	require.NoError(t, err)
	return seq
}

// replicate replicates a record that was checked now, at the end of st.
func replicate(ctx context.Context, st store.Store, line did.OpLine, req store.AppendRequest, entryN int64) error {
	head, err := st.HeadSeq(ctx)
	if err != nil {
		return err
	}
	return st.Replicate(ctx, line, req, head, entryN)
}

func replicateEntry(ctx context.Context, st store.Store, line did.EntryLine) error {
	head, err := st.HeadSeq(ctx)
	if err != nil {
		return err
	}
	return st.ReplicateEntry(ctx, line, head)
}

func wholeLog(t *testing.T, st store.Store) []did.Line {
	t.Helper()
	lines, err := st.Export(context.Background(), 0, 1<<20)
	require.NoError(t, err)
	return lines
}

func storeNow(t *testing.T, st store.Store) time.Time {
	t.Helper()
	now, err := st.Now(context.Background())
	require.NoError(t, err)
	return now
}

// value is a time as an entry has it.
func value(t time.Time) *string { return storetest.Ptr(t.UTC().Format("2006-01-02T15:04:05Z")) }

func errOf[T any](_ T, err error) error { return err }

// with is o with one change.
func with(o store.Options, change func(*store.Options)) store.Options {
	change(&o)
	return o
}

// sealed is the line of an operation that a registry with the receipt key given
// would serve.
func sealed(t *testing.T, key didkey.Signer, seq int64, req store.AppendRequest, at time.Time, sunset *string) did.OpLine {
	t.Helper()
	l := did.OpLine{Seq: seq, DID: req.DID, CID: req.CID, Operation: *req.Op, CreatedAt: did.FormatCreatedAt(at), PQSunset: sunset}
	msg, err := did.OperationReceiptMessage(l.Seq, l.DID, l.CID, l.Operation.Sig, l.CreatedAt, l.PQSunset)
	require.NoError(t, err)
	l.Receipt, err = key.SignDomain(context.Background(), didkey.DomainReceipt, msg)
	require.NoError(t, err)
	return l
}

// sealedEntry is sealed for a registry entry.
func sealedEntry(t *testing.T, key didkey.Signer, seq int64, e did.SignedEntry, at time.Time) did.EntryLine {
	t.Helper()
	l := did.EntryLine{Seq: seq, Entry: e.Entry, Sigs: e.Sigs, CreatedAt: did.FormatCreatedAt(at)}
	msg, err := did.EntryReceiptMessage(&l)
	require.NoError(t, err)
	l.Receipt, err = key.SignDomain(context.Background(), didkey.DomainReceipt, msg)
	require.NoError(t, err)
	return l
}
