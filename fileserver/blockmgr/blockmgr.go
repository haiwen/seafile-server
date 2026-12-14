// Package blockmgr provides operations on blocks
package blockmgr

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/haiwen/seafile-server/fileserver/objstore"
)

var ErrIDMismatch = errors.New("block id doesn't match content")

var store *objstore.ObjectStore

// Init initializes block manager and creates underlying object store.
func Init(seafileConfPath string, seafileDataDir string) {
	store = objstore.New(seafileConfPath, seafileDataDir, "blocks")
}

// Read reads block from storage backend.
func Read(repoID string, blockID string, w io.Writer) error {
	err := store.Read(repoID, blockID, w)
	if err != nil {
		return err
	}

	return nil
}

// Write writes block to storage backend.
func Write(repoID string, blockID string, r io.Reader) error {
	err := store.Write(repoID, blockID, r, false)
	if err != nil {
		return err
	}

	return nil
}

// Exists checks block if exists.
func Exists(repoID string, blockID string) (bool, error) {
	return store.Exists(repoID, blockID)
}

// Stat calculates block size.
func Stat(repoID string, blockID string) (int64, error) {
	ret, err := store.Stat(repoID, blockID)
	return ret, err
}

type BlockReader struct {
	r       io.Reader
	blockID string
	hasher  hash.Hash
	done    bool
	err     error
}

// NewBlockReader creates a reader that verifies the content read from r matches blockID.
func NewBlockReader(r io.Reader, blockID string) *BlockReader {
	return &BlockReader{
		r:       r,
		blockID: blockID,
		hasher:  sha1.New(),
	}
}

func (r *BlockReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, r.err
	}

	n, err := r.r.Read(p)
	if n > 0 {
		r.hasher.Write(p[:n])
	}
	if err == io.EOF {
		r.done = true
		var sumBuf [sha1.Size]byte
		var hexBuf [40]byte
		hex.Encode(hexBuf[:], r.hasher.Sum(sumBuf[:0]))
		if string(hexBuf[:]) != r.blockID {
			r.err = fmt.Errorf("%w: expected %s, got %s", ErrIDMismatch, r.blockID, string(hexBuf[:]))
			return 0, r.err
		}
		r.err = io.EOF
		return n, io.EOF
	}
	return n, err
}
