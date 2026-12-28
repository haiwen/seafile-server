package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

type webLoginRequest struct {
	User     string
	Username string
	Password string
}

// webLogin mirrors Seahub's AuthTokenSerializer: reject a disabled account
// before checking the password, then try the login string and the username
// it maps to, with the same ccnet RPCs Seahub's AuthBackend uses.
func webLogin(w http.ResponseWriter, r *http.Request) {
	var q webLoginRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&q) != nil || q.User == "" || q.Username == "" ||
		q.Password == "" || strings.ContainsRune(q.User+q.Username+q.Password, 0) {
		w.WriteHeader(400)
		return
	}
	out, err := checkLogin(q)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func checkLogin(q webLoginRequest) (map[string]any, error) {
	call := rpcclient.Call
	lookup := func(email string) (map[string]any, error) {
		raw, err := call("get_emailuser_with_import", email)
		if err != nil || raw == nil {
			return nil, err
		}
		account, ok := raw.(map[string]any)
		if !ok {
			return nil, errUnsupported
		}
		return account, nil
	}
	account, err := lookup(q.Username)
	if err != nil {
		return nil, err
	}
	if account != nil && account["is-active"] != true {
		return map[string]any{"status": "disabled"}, nil
	}
	candidates := []string{q.User}
	if q.Username != q.User {
		candidates = append(candidates, q.Username)
	}
	for i, candidate := range candidates {
		account, err := lookup(candidate)
		if err != nil {
			return nil, err
		}
		if account == nil {
			continue
		}
		email, _ := account["email"].(string)
		ret, err := call("validate_emailuser", email, q.Password)
		if err != nil {
			return nil, err
		}
		if ret != float64(0) {
			continue
		}
		// Seahub issues a token to an inactive login-string match. Keep that
		// odd case, and anything without a clean role, in Seahub.
		if account["is-active"] != true || (i == 0 && q.Username != q.User) {
			return nil, errUnsupported
		}
		role, ok := account["role"].(string)
		if !ok {
			return nil, errUnsupported
		}
		return map[string]any{"status": "ok", "email": email, "role": role}, nil
	}
	return map[string]any{"status": "bad"}, nil
}
