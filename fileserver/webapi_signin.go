package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

// The caller's own password (webapi/signin.ts). Without a new one this only checks the old one.
type passwordRequest struct {
	User string
	Old  string
	New  string
}

func (q passwordRequest) valid() bool {
	return q.User != "" && q.Old != "" && q.New != "!" && !strings.ContainsRune(q.User+q.Old+q.New, 0)
}

func serveWebPassword(w http.ResponseWriter, r *http.Request) {
	var q passwordRequest
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&q) != nil || !q.valid() {
		w.WriteHeader(503)
		return
	}
	out, err := webPassword(q)
	replyWebWrite(w, out, err)
}

func webPassword(q passwordRequest) (any, error) {
	raw, err := rpcclient.Call("get_emailuser", q.User)
	account, _ := raw.(map[string]any)
	id, ok := account["id"].(float64)
	if err != nil || !ok || account["is-active"] != true || account["email"] != q.User || account["source"] != "DB" {
		return nil, errUnsupported
	}
	ret, err := rpcclient.Call("validate_emailuser", q.User, q.Old)
	if err != nil {
		return nil, errUnsupported
	}
	valid := ret == float64(0)
	if q.New == "" {
		return map[string]bool{"valid": valid}, nil
	}
	if !valid {
		return nil, errUnsupported
	}
	// User.set_password withdraws the sync tokens, then User.save stores the password.
	if _, err := rpcclient.Call("delete_repo_tokens_by_email", q.User); err != nil {
		return nil, errWriteFailed
	}
	staff := 0
	if account["is-staff"] == true {
		staff = 1
	}
	if ret, err := rpcclient.Call("update_emailuser", "DB", int(id), q.New, staff, 1); err != nil || ret != float64(0) {
		return nil, errWriteFailed
	}
	tokenCache.Range(func(key, value any) bool {
		if info, ok := value.(*tokenInfo); ok && info.email == q.User {
			tokenCache.Delete(key)
		}
		return true
	})
	return map[string]bool{"valid": true}, nil
}
