package main

import (
	"strings"
	"testing"
)

func TestValidKeys(t *testing.T) {
	hex := func(n int) *string { s := strings.Repeat("a1", n/2); return &s }
	algo, params, unknown, empty := "argon2id", "2,102400,8", "md5", ""
	good := func() repoRequest { return repoRequest{EncVersion: 2, RandomKey: hex(96), Magic: hex(64)} }
	for name, c := range map[string]struct {
		change func(*repoRequest)
		want   bool
	}{
		"v2":          {func(q *repoRequest) {}, true},
		"no version":  {func(q *repoRequest) { q.EncVersion = 0 }, false},
		"v3, no salt": {func(q *repoRequest) { q.EncVersion = 3 }, false},
		"v4":          {func(q *repoRequest) { q.EncVersion, q.Salt = 4, hex(64) }, true},
		"v5":          {func(q *repoRequest) { q.EncVersion, q.Salt = 5, hex(64) }, false},
		"no magic":    {func(q *repoRequest) { q.Magic = nil }, false},
		"short key":   {func(q *repoRequest) { q.RandomKey = hex(94) }, false},
		"password hash": {func(q *repoRequest) {
			q.Magic, q.PwdHash, q.PwdHashAlgo, q.PwdHashParams = nil, hex(64), &algo, &params
		}, true},
		"no hash":      {func(q *repoRequest) { q.PwdHashAlgo, q.PwdHashParams = &algo, &params }, false},
		"unknown hash": {func(q *repoRequest) { q.PwdHash, q.PwdHashAlgo, q.PwdHashParams = hex(64), &unknown, &params }, false},
		"empty hash":   {func(q *repoRequest) { q.PwdHashAlgo = &empty }, false},
	} {
		q := good()
		c.change(&q)
		if got := validKeys(q); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}
