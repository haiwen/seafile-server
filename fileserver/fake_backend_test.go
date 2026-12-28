package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/haiwen/seafile-server/fileserver/blockmgr"
	"github.com/haiwen/seafile-server/fileserver/commitmgr"
	"github.com/haiwen/seafile-server/fileserver/fsmgr"
	"github.com/haiwen/seafile-server/fileserver/option"
	"github.com/haiwen/seafile-server/fileserver/repomgr"
	"github.com/haiwen/seafile-server/fileserver/searpc"
	"github.com/haiwen/seafile-server/fileserver/workerpool"
)

const (
	testOriginID  = "b1f2ad61-9164-418a-a47f-ab805dbd5694"
	testVirtualID = "b1f2ad61-9164-418a-a47f-ab805dbd5695"
)

// fakeBackend stands in for the database and the RPC server. Objects are kept in a temporary directory.
type fakeBackend struct {
	t        *testing.T
	mu       sync.Mutex
	heads    map[string]string
	virtual  map[string]repomgr.VRepoInfo
	tmpFiles map[string]string
	sizes    map[string]string // repo id to the head of the computed size
	tokens   map[string]map[string]string

	headMoves   bool // another writer always commits first
	branchReads int
	failPath    bool // changes of a virtual repo's path fail
}

func newFakeBackend(t *testing.T) *fakeBackend {
	b := &fakeBackend{t: t, heads: map[string]string{}, virtual: map[string]repomgr.VRepoInfo{},
		tmpFiles: map[string]string{}, sizes: map[string]string{}, tokens: map[string]map[string]string{}}

	option.DBOpTimeout = time.Minute
	option.DefaultQuota = option.InfiniteQuota
	option.FixedBlockSize = 1 << 23
	option.MaxIndexingThreads = 1
	absDataDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(absDataDir, "httptemp", "cluster-shared"), 0700); err != nil {
		t.Fatal(err)
	}
	fsmgr.Init(absDataDir, absDataDir, 1<<20)
	commitmgr.Init(absDataDir, absDataDir)
	blockmgr.Init(absDataDir, absDataDir)

	seafileDB = sql.OpenDB(b)
	repomgr.Init(seafileDB)

	// The path of t.TempDir() can exceed the length limit of a socket.
	dir, err := os.MkdirTemp("", "rpc")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	go b.serveRPC(listener)
	rpcclient = searpc.Init(filepath.Join(dir, "s"), "test", 1)

	mergeVirtualRepoPool = workerpool.CreateWorkerPool(mergeVirtualRepo, 1)
	updateSizePool = workerpool.CreateWorkerPool(computeRepoSize, 1)
	indexFilePool = workerpool.CreateWorkerPool(indexFileWorker, 1)
	t.Cleanup(func() {
		indexFilePool.Shutdown()
		mergeVirtualRepoPool.Shutdown()
		updateSizePool.Shutdown()
		listener.Close()
		os.RemoveAll(dir)
		seafileDB.Close()
	})
	return b
}

// commit makes root the new head of a repo.
func (b *fakeBackend) commit(repoID, root string) string {
	b.t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	commit := commitmgr.NewCommit(repoID, b.heads[repoID], root, "u", "test")
	commit.RepoName = "test"
	commit.Version = 1
	if err := commitmgr.Save(commit); err != nil {
		b.t.Fatal(err)
	}
	b.heads[repoID] = commit.CommitID
	return commit.CommitID
}

// share creates a virtual repo of a folder in the origin repo.
func (b *fakeBackend) share(path string) { //nolint:unused // not every test file needs it
	b.t.Helper()
	b.commit(testVirtualID, b.id(testOriginID, path))
	b.mu.Lock()
	defer b.mu.Unlock()
	b.virtual[testVirtualID] = repomgr.VRepoInfo{RepoID: testVirtualID, OriginRepoID: testOriginID,
		Path: path, BaseCommitID: b.heads[testOriginID]}
}

// id returns the object id of a path in the head commit, or an empty string.
func (b *fakeBackend) id(repoID, path string) string {
	b.t.Helper()
	b.mu.Lock()
	head := b.heads[repoID]
	b.mu.Unlock()
	commit, err := commitmgr.Load(repoID, head)
	if err != nil {
		b.t.Fatal(err)
	}
	id, _, err := fsmgr.GetObjIDByPath(testOriginID, commit.RootID, path)
	if err != nil && !errors.Is(err, fsmgr.ErrPathNoExist) {
		b.t.Fatal(err)
	}
	return id
}

func (b *fakeBackend) info(repoID string) repomgr.VRepoInfo { //nolint:unused // not every test file needs it
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.virtual[repoID]
}

func (b *fakeBackend) sizeIsCurrent(repoID string) bool { //nolint:unused // not every test file needs it
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sizes[repoID] == b.heads[repoID]
}

// testDir saves a folder. Its entries map a name to a file ID, or with a trailing "/" to a folder ID.
func testDir(t *testing.T, entries map[string]string) string {
	t.Helper()
	var dents []*fsmgr.SeafDirent
	for name, id := range entries {
		mode := uint32(syscall.S_IFREG | 0644)
		if strings.HasSuffix(name, "/") {
			mode = syscall.S_IFDIR | 0644
		}
		dents = append(dents, fsmgr.NewDirent(id, strings.TrimSuffix(name, "/"), mode, 1, "u", 1))
	}
	sort.Sort(Dirents(dents))
	dir, err := fsmgr.NewSeafdir(1, dents)
	if err != nil {
		t.Fatal(err)
	}
	if err := fsmgr.SaveSeafdir(testOriginID, dir); err != nil {
		t.Fatal(err)
	}
	return dir.DirID
}

func (b *fakeBackend) serveRPC(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			for {
				size := make([]byte, 4)
				if _, err := io.ReadFull(conn, size); err != nil {
					return
				}
				body := make([]byte, binary.LittleEndian.Uint32(size))
				if _, err := io.ReadFull(conn, body); err != nil {
					return
				}
				var req struct {
					Request string `json:"request"`
				}
				var call []any
				json.Unmarshal(body, &req)
				json.Unmarshal([]byte(req.Request), &call)
				var ret any
				if call[0] == "seafile_web_query_access_token" {
					b.mu.Lock()
					ret = b.tokens[call[1].(string)]
					b.mu.Unlock()
				}
				reply, _ := json.Marshal(map[string]any{"ret": ret})
				conn.Write(append(binary.LittleEndian.AppendUint32(nil, uint32(len(reply))), reply...))
			}
		}()
	}
}

func (b *fakeBackend) Connect(context.Context) (driver.Conn, error) { return fakeConn{b}, nil }
func (b *fakeBackend) Driver() driver.Driver                        { return nil }

type fakeConn struct{ b *fakeBackend }

func (c fakeConn) Prepare(query string) (driver.Stmt, error) { return fakeStmt{c.b, query}, nil }
func (fakeConn) Close() error                                { return nil }
func (fakeConn) Begin() (driver.Tx, error)                   { return fakeTx{}, nil }

type fakeTx struct{}

func (fakeTx) Commit() error   { return nil }
func (fakeTx) Rollback() error { return nil }

type fakeStmt struct {
	b     *fakeBackend
	query string
}

func (fakeStmt) Close() error  { return nil }
func (fakeStmt) NumInput() int { return -1 }

func (s fakeStmt) Exec(args []driver.Value) (driver.Result, error) {
	b := s.b
	b.mu.Lock()
	defer b.mu.Unlock()
	arg := func(i int) string { return args[i].(string) }
	has := func(prefix string) bool { return strings.HasPrefix(s.query, prefix) }
	switch {
	case has("UPDATE Branch"):
		b.heads[arg(2)] = arg(0)
	case has("UPDATE VirtualRepo"):
		info := b.virtual[arg(2)]
		if b.failPath && info.Path != arg(1) {
			return nil, errors.New("path update failed")
		}
		info.BaseCommitID, info.Path = arg(0), arg(1)
		b.virtual[arg(2)] = info
	case has("DELETE FROM VirtualRepo"):
		delete(b.virtual, arg(0))
	case has("INSERT INTO WebUploadTempFiles"):
		b.tmpFiles[arg(1)] = arg(2)
	case has("DELETE FROM WebUploadTempFiles"):
		delete(b.tmpFiles, arg(1))
	case has("INSERT INTO RepoSize"):
		b.sizes[arg(0)] = arg(2)
	}
	return driver.RowsAffected(1), nil
}

func (s fakeStmt) Query(args []driver.Value) (driver.Rows, error) {
	b := s.b
	b.mu.Lock()
	defer b.mu.Unlock()
	arg := func(i int) string { return args[i].(string) }
	has := func(prefix string) bool { return strings.HasPrefix(s.query, prefix) }
	rows := &fakeRows{}
	add := func(row ...driver.Value) { rows.rows = append(rows.rows, row) }
	switch {
	case has("SELECT r.repo_id, b.commit_id"):
		if head := b.heads[arg(0)]; head != "" {
			if v, ok := b.virtual[arg(0)]; ok {
				add(arg(0), head, v.OriginRepoID, v.Path, v.BaseCommitID)
			} else {
				add(arg(0), head, nil, nil, nil)
			}
		}
	case has("SELECT commit_id FROM Branch"):
		b.branchReads++
		if b.headMoves {
			add("another commit")
		} else {
			add(b.heads[arg(1)])
		}
	case has("SELECT 1 FROM VirtualRepo"):
		if _, ok := b.virtual[arg(0)]; ok {
			add(int64(1))
		}
	case has("SELECT repo_id FROM VirtualRepo"):
		for id, v := range b.virtual {
			if v.OriginRepoID == arg(0) {
				add(id)
			}
		}
	case has("SELECT repo_id, origin_repo, path, base_commit FROM VirtualRepo"):
		for id, v := range b.virtual {
			if id == arg(0) || v.OriginRepoID == arg(0) {
				add(id, v.OriginRepoID, v.Path, v.BaseCommitID)
			}
		}
	case has("SELECT tmp_file_path"):
		if file := b.tmpFiles[arg(1)]; file != "" {
			add(file)
		}
	case has("SELECT owner_id"):
		add("u")
	case has("SELECT quota"):
		add(int64(option.DefaultQuota))
	}
	return rows, nil
}

type fakeRows struct{ rows [][]driver.Value }

func (r *fakeRows) Columns() []string {
	if len(r.rows) == 0 {
		return nil
	}
	return make([]string, len(r.rows[0]))
}
func (*fakeRows) Close() error { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}
