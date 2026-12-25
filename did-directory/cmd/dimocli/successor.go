package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
)

// successor is what an operation puts in force that nobody else has: a DID's new key,
// the opening of its new era, or both.
type successor struct {
	Signer  *fileSigner // nil when the key is somebody else's, or in Turnkey
	Opening *control.Opening
}

// successorFile is a successor on the disk, beside the files whose place it takes once the
// directory has the operation. It is a KeyEntry with more in it, so that taking the key's
// place is one rename.
type successorFile struct {
	KeyEntry
	// CID is the operation's, and Prev that of the one it follows.
	CID     string           `json:"cid"`
	Prev    string           `json:"prev"`
	Opening *control.Opening `json:"opening,omitempty"`

	path string
}

// submitSuccessor sends op, which puts s in force for d. s is on the disk before that, in
// a file of its own, and takes the place of what is there once the directory has op. A run
// that ends anywhere in between leaves both, and the next command for d goes on (settle).
func submitSuccessor(ctx context.Context, c *client.Client, d string, op *did.Operation, s successor) (*client.SubmitResponse, error) {
	if s.Signer == nil && s.Opening == nil {
		return c.Submit(ctx, d, op)
	}
	f, err := s.store(d, op)
	if err != nil {
		return nil, fmt.Errorf("nothing was sent, as the new key can't be stored: %w", err)
	}
	resp, err := c.Submit(ctx, d, op)
	if err == nil {
		if err := f.takePlace(d, s.Signer != nil, true); err != nil {
			return nil, fmt.Errorf("the directory took it, but the new key is still in %s: %w. It has to stay: the next command for %s puts it in its place", f.path, err, d)
		}
		// What earlier runs left can't be taken any more. If that can't be seen now, the
		// next command sees it.
		_ = settle(ctx, c, d)
		return resp, nil
	}
	// The answer may be lost, and the operation taken.
	switch taken, open, askErr := f.settle(ctx, c, d); {
	case askErr != nil:
		return nil, fmt.Errorf("%w; whether the directory took it isn't known (%w). The new key is in %s, and has to stay there with the old one: the next command for %s finds out", err, askErr, f.path, d)
	case taken:
		return &client.SubmitResponse{DID: d, CID: f.CID}, nil
	case open:
		return nil, fmt.Errorf("%w; the directory doesn't have it, so the old key counts. The new one stays in %s until the directory has gone on without it", err, f.path)
	}
	return nil, err
}

// store writes s for the operation op on d.
func (s successor) store(d string, op *did.Operation) (*successorFile, error) {
	cid, err := did.ComputeCID(op)
	if err != nil {
		return nil, err
	}
	f := &successorFile{KeyEntry: KeyEntry{DID: d}, CID: cid, Opening: s.Opening}
	if op.Prev != nil {
		f.Prev = *op.Prev
	}
	if s.Signer != nil {
		if f.KeyEntry, err = entryOf(d, s.Signer); err != nil {
			return nil, err
		}
	}
	f.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	// Each operation has a file of its own: another run's is never written over.
	f.path = strings.TrimSuffix(keyFilePath(d), ".json") + ".next-" + cid[max(0, len(cid)-16):] + ".json"
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(keystoreDir(), 0o700); err != nil {
		return nil, err
	}
	return f, replaceSecretFile(f.path, data)
}

// settle deals with what an earlier run for d left: a new key or opening whose operation
// the directory may have taken or not. The one in force is in its place afterwards. When
// there is something to find out and the directory can't be asked, nothing is changed and
// that is the error. A nil c is the directory of DIRECTORY_URL.
func settle(ctx context.Context, c *client.Client, d string) error {
	files, err := os.ReadDir(keystoreDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	prefix := strings.TrimSuffix(filepath.Base(keyFilePath(d)), ".json") + ".next-"
	for _, file := range files {
		if !strings.HasPrefix(file.Name(), prefix) || !strings.HasSuffix(file.Name(), ".json") {
			continue
		}
		path := filepath.Join(keystoreDir(), file.Name())
		data, err := readSecretFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue // another run dealt with it
		}
		if err != nil {
			return err
		}
		f := &successorFile{path: path}
		if err := json.Unmarshal(data, f); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if c == nil {
			c = newDirectory(defaultServer())
		}
		if _, _, err := f.settle(ctx, c, d); err != nil {
			return fmt.Errorf("%s has a new key in %s, and an old one in %s. An earlier run ended before it knew which of them counts, and that can't be found out now: %w. Neither was changed, and both have to stay", d, path, keyFilePath(d), err)
		}
	}
	return nil
}

// settle asks the directory about f's operation. taken is that it is in force, and f in its
// place. open is that it may still be taken, so that f stays where it is. Otherwise the
// directory has gone on without it, and f is out of the way (retire).
func (f *successorFile) settle(ctx context.Context, c *client.Client, d string) (taken, open bool, err error) {
	_, ops, err := history(ctx, c, d)
	if err != nil {
		return false, false, err
	}
	at := func(want string) int {
		return slices.IndexFunc(ops, func(op did.Operation) bool {
			cid, err := did.ComputeCID(&op)
			return err == nil && cid == want
		})
	}
	if at(f.CID) < 0 {
		// An operation is only ever taken right after the one that it names.
		switch at(f.Prev) {
		case -1:
			return false, false, errors.New("the directory's answer lacks the operation before it too, so it is an old one, or another directory's")
		case len(ops) - 1:
			return false, true, nil
		}
		return false, false, f.retire()
	}
	inForce := false
	if f.PrivateKeyBase64 != "" {
		s, err := readSigner(f.path)
		if errors.Is(err, os.ErrNotExist) { // another run put it in its place
			return true, false, nil
		}
		if err != nil {
			return false, false, err
		}
		inForce = slices.Contains(ops[len(ops)-1].RotationKeys, s.DIDKey())
	}
	era := did.ResolveControlState(d, ops).FinalEra()
	present := f.Opening != nil && era != nil && control.Verify(era.Commitment, *f.Opening) == nil
	return inForce || present, false, f.takePlace(d, inForce, present)
}

// takePlace puts what f has into its place, the key last: until then the next run finds f
// and does it all again. inForce is whether f's key counts now, and present whether its
// opening is of the present era. One of an earlier era is kept beside.
func (f *successorFile) takePlace(d string, inForce, present bool) error {
	if f.Opening != nil {
		if err := f.placeOpening(d, present); err != nil {
			return err
		}
	}
	if inForce {
		if err := f.keepOld(d); err != nil {
			return err
		}
		if err := gone(os.Rename(f.path, keyFilePath(d))); err != nil {
			return err
		}
		return syncDir(keystoreDir())
	}
	return f.retire()
}

// keepOld gives the key whose place f takes a second name beside it, which it keeps when
// f's takes the first. A directory that is put back to an older backup goes by that one
// again. The name is never written twice: a run that comes after another finds f's own
// key in the place, and the old one is kept already.
//
// Where the disk has no second names (exFAT, some network folders) the key is copied
// into a file that must be new, which keeps the same promise.
func (f *successorFile) keepOld(d string) error {
	err := linkFile(keyFilePath(d), f.aside(".before-"))
	if err == nil || errors.Is(err, os.ErrExist) {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return gone(err)
	}
	old, err := os.ReadFile(keyFilePath(d))
	if err != nil {
		return gone(err)
	}
	copied, err := os.OpenFile(f.aside(".before-"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = copied.Write(old)
	if err == nil {
		err = copied.Sync()
	}
	if err = errors.Join(err, copied.Close()); err != nil {
		// Half a copy under this name would pass for the old key at the next run.
		return errors.Join(err, os.Remove(copied.Name()))
	}
	return syncDir(filepath.Dir(copied.Name()))
}

// linkFile is os.Link, which a test replaces with a disk that has no second names.
var linkFile = os.Link

// aside is f's path with kind in place of ".next-".
func (f *successorFile) aside(kind string) string {
	dir, name := filepath.Split(f.path)
	return filepath.Join(dir, strings.Replace(name, ".next-", kind, 1))
}

// retire takes f out of the way. A key is never deleted: that it doesn't count is only the
// directory's word, and nobody could make it again.
func (f *successorFile) retire() error {
	if f.PrivateKeyBase64 == "" {
		return gone(os.Remove(f.path))
	}
	if err := gone(os.Rename(f.path, f.aside(".unused-"))); err != nil {
		return err
	}
	return syncDir(keystoreDir())
}

// gone is err but for a file that isn't there: another run was faster, and did the same.
func gone(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// placeOpening stores f's opening as d's. The one before stays beside it, as only that
// proves who had the car in its era, and the org host may not have it.
func (f *successorFile) placeOpening(d string, present bool) error {
	data, err := json.MarshalIndent(f.Opening, "", "  ")
	if err != nil {
		return err
	}
	if !present {
		return replaceSecretFile(earlierOpeningPath(d, f.Opening.Era), data)
	}
	old, err := os.ReadFile(openingFilePath(d))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && !bytes.Equal(old, data) {
		var o control.Opening
		if json.Unmarshal(old, &o) == nil && o != *f.Opening {
			if o.Era > f.Opening.Era { // another run went on from here meanwhile
				return f.placeOpening(d, false)
			}
			if err := replaceSecretFile(earlierOpeningPath(d, o.Era), old); err != nil {
				return err
			}
		}
	}
	return replaceSecretFile(openingFilePath(d), data)
}

// earlierOpeningPath is where the opening of an era that is over is kept.
func earlierOpeningPath(d string, era uint64) string {
	return strings.TrimSuffix(openingFilePath(d), ".json") + "." + strconv.FormatUint(era, 10) + ".json"
}
