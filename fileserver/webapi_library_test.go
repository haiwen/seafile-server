package main

import "testing"

func TestLibraryRequestClean(t *testing.T) {
	const repo, commit = "0b1f2f0e-0000-4000-8000-000000000000", "0123456789012345678901234567890123456789"
	for _, c := range []struct {
		q    libraryRequest
		want bool
	}{
		{libraryRequest{User: "a@b", Op: "view", Repo: repo, Path: "/"}, true},
		{libraryRequest{User: "a@b", Op: "commit-dir", Repo: repo, Path: "/a", Commit: commit}, true},
		{libraryRequest{User: "a@b", Op: "deleted"}, true},
		{libraryRequest{User: "a@b", Op: "task", Task: repo}, true},
		{libraryRequest{Op: "deleted"}, false},
		{libraryRequest{User: "a@b", Op: "task", Task: "x"}, false},
		{libraryRequest{User: "a@b", Op: "view", Repo: "x", Path: "/"}, false},
		{libraryRequest{User: "a@b", Op: "view", Repo: repo}, false},
		{libraryRequest{User: "a@b", Op: "view", Repo: repo, Path: "/a/../b"}, false},
		{libraryRequest{User: "a@b", Op: "view", Repo: repo, Path: "/e\u0301"}, false},
		{libraryRequest{User: "a@b", Op: "revert", Repo: repo, Path: "/", Commit: "HEAD"}, false},
		{libraryRequest{User: "a@b", Op: "password", Repo: repo, Path: "/", Password: "a\x00"}, false},
	} {
		if got := c.q.clean(); got != c.want {
			t.Errorf("%+v: got %v", c.q, got)
		}
	}
}
