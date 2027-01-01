package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/haiwen/seafile-server/fileserver/commitmgr"
	"github.com/haiwen/seafile-server/fileserver/option"
	"github.com/haiwen/seafile-server/fileserver/repomgr"
)

const branchTestRepoID = "7c2b9a4e-1d35-4f0a-9c61-2f8e5b3a6d17"

var errBranchTestDB = errors.New("database is unavailable")

// branchTestDB is a minimal database/sql driver holding the Branch table's
// head commit id. The operation named by failOn returns errBranchTestDB.
type branchTestDB struct {
	head   string
	failOn string
}

func (d *branchTestDB) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d *branchTestDB) Driver() driver.Driver                        { return nil }
func (d *branchTestDB) Close() error                                 { return nil }
func (d *branchTestDB) Rollback() error                              { return nil }

func (d *branchTestDB) fail(op string) error {
	if d.failOn == op {
		return errBranchTestDB
	}
	return nil
}

func (d *branchTestDB) Begin() (driver.Tx, error) { return d, d.fail("begin") }
func (d *branchTestDB) Commit() error             { return d.fail("commit") }
func (d *branchTestDB) Prepare(q string) (driver.Stmt, error) {
	return &branchTestStmt{db: d, query: q}, nil
}

type branchTestStmt struct {
	db    *branchTestDB
	query string
}

func (s *branchTestStmt) Close() error  { return nil }
func (s *branchTestStmt) NumInput() int { return -1 }

func (s *branchTestStmt) Exec([]driver.Value) (driver.Result, error) {
	return driver.RowsAffected(1), s.db.fail("update")
}

func (s *branchTestStmt) Query([]driver.Value) (driver.Rows, error) {
	if !strings.Contains(s.query, "FROM Branch") {
		// Treat the repo as virtual after a successful update, so that
		// no event is published over RPC.
		return &branchTestRows{head: "1", done: !strings.Contains(s.query, "FROM VirtualRepo")}, nil
	}
	return &branchTestRows{head: s.db.head}, s.db.fail("select")
}

type branchTestRows struct {
	head string
	done bool
}

func (r *branchTestRows) Columns() []string { return []string{"commit_id"} }
func (r *branchTestRows) Close() error      { return nil }

func (r *branchTestRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.head
	return nil
}

func TestGenCommitNeedRetry(t *testing.T) {
	dir := t.TempDir()
	commitmgr.Init(dir, dir)

	head := commitmgr.NewCommit(branchTestRepoID, "", mergeTestCommitID, "seafile", "head")
	if err := commitmgr.Save(head); err != nil {
		t.Fatalf("failed to save head commit: %v", err)
	}
	commit := commitmgr.NewCommit(branchTestRepoID, head.CommitID, mergeTestCommitID, "seafile", "new")
	repo := &repomgr.Repo{ID: branchTestRepoID, StoreID: branchTestRepoID, HeadCommitID: head.CommitID}

	oldDB, oldTimeout := seafileDB, option.DBOpTimeout
	defer func() { seafileDB, option.DBOpTimeout = oldDB, oldTimeout }()
	option.DBOpTimeout = 10 * time.Second

	run := func(db *branchTestDB) (bool, error) {
		seafileDB = sql.OpenDB(db)
		defer seafileDB.Close()
		repomgr.Init(seafileDB)
		var commitID string
		return genCommitNeedRetry(repo, head, commit, commit.RootID, "seafile", true, &commitID, "", false)
	}

	retry, err := run(&branchTestDB{head: head.CommitID})
	if retry || err != nil {
		t.Errorf("successful update: got retry=%v, err=%v", retry, err)
	}

	retry, err = run(&branchTestDB{head: commit.CommitID})
	if !retry || err != nil {
		t.Errorf("head moved: got retry=%v, err=%v, want retry", retry, err)
	}

	for _, op := range []string{"begin", "select", "update", "commit"} {
		retry, err = run(&branchTestDB{head: head.CommitID, failOn: op})
		// updateBranch formats the BeginTx error with %v, so compare the text.
		if retry || err == nil || !strings.Contains(err.Error(), errBranchTestDB.Error()) {
			t.Errorf("%s failure: got retry=%v, err=%v, want the database error", op, retry, err)
		}
	}
}
