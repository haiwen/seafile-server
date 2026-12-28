// Package blockmgr provides operations on blocks
package blockmgr

import (
	"io"

	"github.com/haiwen/seafile-server/fileserver/objstore"
	"github.com/haiwen/seafile-server/fileserver/utils"
)

var store *objstore.ObjectStore

// Init initializes block manager and creates underlying object store.
func Init(seafileConfPath string, seafileDataDir string) {
	store = objstore.New(seafileConfPath, seafileDataDir, "blocks")
}

// Read reads block from storage backend.
func Read(repoID string, blockID string, w io.Writer) error {
	if err := utils.VerifyIDs(repoID, blockID); err != nil {
		return err
	}

	err := store.Read(repoID, blockID, w)
	if err != nil {
		return err
	}

	return nil
}

// Write writes block to storage backend.
func Write(repoID string, blockID string, r io.Reader) error {
	if err := utils.VerifyIDs(repoID, blockID); err != nil {
		return err
	}

	err := store.Write(repoID, blockID, r, false)
	if err != nil {
		return err
	}

	return nil
}

// Exists checks block if exists.
func Exists(repoID string, blockID string) (bool, error) {
	if err := utils.VerifyIDs(repoID, blockID); err != nil {
		return false, err
	}

	return store.Exists(repoID, blockID)
}

// Stat calculates block size.
func Stat(repoID string, blockID string) (int64, error) {
	if err := utils.VerifyIDs(repoID, blockID); err != nil {
		return -1, err
	}

	ret, err := store.Stat(repoID, blockID)
	return ret, err
}
