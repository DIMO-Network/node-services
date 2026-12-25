package triggersrepo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/DIMO-Network/server-garage/pkg/richerrors"
)

// OverLimitError refuses to give an owner more than Max of something, of which it
// has Have.
type OverLimitError struct{ Have, Max int }

func (e *OverLimitError) Error() string {
	return fmt.Sprintf("over the limit: has %d, may have %d", e.Have, e.Max)
}

const (
	// ownerLocks is the first key of vt's advisory locks on an owner.
	ownerLocks = 0x7674
	// ownerLockWait is how long a request waits for the owner's others.
	ownerLockWait = 10 * time.Second
	// ownerWriteTime is how long one transaction may take under the lock.
	ownerWriteTime = 10 * time.Second
)

var errOwnerBusy = errors.New("other requests of this owner are being written")

// underOwnerLock runs write in a transaction that no other of the owner's runs
// beside, so what it counts is still so when it writes. write uses tx alone. A
// request that has to wait keeps no connection meanwhile: an owner with many at
// once would take all of them from the others.
func (r *Repository) underOwnerLock(ctx context.Context, owner string, write func(tx *sql.Tx) error) error {
	until := time.Now().Add(r.lockWait)
	for wait := 5 * time.Millisecond; ; wait = min(2*wait, 100*time.Millisecond) {
		locked, err := r.tryOwnerLock(ctx, owner, write)
		if locked || err != nil {
			return err
		}
		if time.Now().After(until) {
			return richerrors.Error{
				ExternalMsg: "Too many of your requests at once, try again",
				Err:         errOwnerBusy,
				Code:        http.StatusTooManyRequests,
			}
		}
		select {
		case <-time.After(wait/2 + rand.N(wait)):
		case <-ctx.Done():
			return ownerLockError(ctx.Err())
		}
	}
}

func (r *Repository) tryOwnerLock(ctx context.Context, owner string, write func(tx *sql.Tx) error) (locked bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, ownerWriteTime)
	defer cancel()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, ownerLockError(err)
	}
	defer RollbackTx(ctx, tx)
	if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock($1, hashtext($2))", ownerLocks, owner).Scan(&locked); err != nil {
		return false, ownerLockError(err)
	}
	if !locked {
		return false, nil
	}
	if err := write(tx); err != nil {
		return true, err
	}
	if err := tx.Commit(); err != nil {
		return true, ownerLockError(err)
	}
	return true, nil
}

func ownerLockError(err error) error {
	return richerrors.Error{ExternalMsg: "Error writing for this owner", Err: err, Code: http.StatusInternalServerError}
}
