package main

import "testing"

func TestStaffAccount(t *testing.T) {
	account := func(key string, value any) map[string]any {
		a := map[string]any{"email": "a@b", "is-active": true, "is-staff": true}
		if key != "" {
			a[key] = value
		}
		return a
	}
	if err := staffAccount(account("", nil), "a@b"); err != nil {
		t.Error("active staff refused")
	}
	for _, c := range []map[string]any{nil, {}, account("is-staff", false), account("is-active", false), account("is-staff", nil),
		account("is-active", nil), account("is-staff", float64(1)), account("email", "A@b")} {
		if staffAccount(c, "a@b") == nil {
			t.Errorf("%v accepted", c)
		}
	}
	if staffAccount(map[string]any{"email": "", "is-active": true, "is-staff": true}, "") == nil {
		t.Error("empty name accepted")
	}
}

func TestAdminRequestClean(t *testing.T) {
	for _, c := range []struct {
		q  adminRequest
		ok bool
	}{
		{adminRequest{User: "a@b"}, true},
		{adminRequest{}, false},
		{adminRequest{User: "a@b", Name: "x\x00"}, false},
		{adminRequest{User: "a@b", Repo: "../etc"}, false},
		{adminRequest{User: "a@b", OrderBy: "name; DROP"}, false},
		{adminRequest{User: "a@b", Start: -1}, false},
		{adminRequest{User: "a@b", Emails: make([]string, adminBatch+1)}, false},
	} {
		if c.q.clean() != c.ok {
			t.Errorf("%+v", c.q)
		}
	}
}
