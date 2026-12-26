package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
)

// createFile writes a file that somebody's DID may come to depend on: a key, the
// openings of commitments, a signed operation. It is 0600, never takes the place of a
// file that is there, and is on the disk itself when createFile returns. If that fails
// nothing is left behind.
func createFile(path string, data []byte) (err error) {
	defer func() { err = signui.Outside(err) }()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return errFileThere(path)
	}
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return syncDirOf(path)
}

// checkNoFile fails if createFile would find a file at path, for a command to stop
// before it asks or signs anything. createFile has the last word.
func checkNoFile(path string) error {
	switch _, err := os.Lstat(path); {
	case err == nil:
		return errFileThere(path)
	case errors.Is(err, os.ErrNotExist):
		return nil
	default:
		return signui.Outside(err)
	}
}

func errFileThere(path string) error {
	return fmt.Errorf("%s exists, and nothing is written over: give another file", signui.Name(path))
}

// syncDirOf makes the name of a new file outlast a power cut, as its content does.
// Windows has no such call.
func syncDirOf(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
