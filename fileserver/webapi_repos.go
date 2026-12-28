package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/haiwen/seafile-server/fileserver/utils"
)

// Library creation and deletion for webapi. As in webapi_writes.go, checks
// finish before the first mutation, and errWriteFailed means Seahub must not
// repeat the request.
type repoRequest struct {
	User  string
	Repo  string
	Name  string
	Desc  string
	Roles map[string]bool // Seahub's can_add_repo for each role
	Web   bool            // no sync token
	// Encrypts a library whose keys the server makes.
	Password string
	// Keys a client generated for its encrypted library.
	EncVersion    int
	Magic         *string
	RandomKey     *string
	Salt          *string
	PwdHash       *string
	PwdHashAlgo   *string
	PwdHashParams *string
}

func serveWebRepos(w http.ResponseWriter, r *http.Request) {
	var q repoRequest
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&q) != nil ||
		q.User == "" || strings.ContainsRune(q.User+q.Repo+q.Name+q.Desc+q.Password, 0) ||
		(q.Repo != "" && (len(q.Repo) != 36 || strings.ToLower(q.Repo) != q.Repo || !utils.IsValidUUID(q.Repo))) {
		w.WriteHeader(503)
		return
	}
	out, err := webRepos(r.Context(), r.URL.Path, q)
	replyWebWrite(w, out, err)
}

func isHex(s *string, size int) bool {
	return s != nil && len(*s) == size && strings.Trim(*s, "0123456789abcdef") == ""
}

// validKeys repeats the checks of create_repo_common, so that its refusal
// still reaches Seahub.
func validKeys(q repoRequest) bool {
	if q.EncVersion < 2 || q.EncVersion > 4 || !isHex(q.RandomKey, 96) || (q.EncVersion >= 3 && !isHex(q.Salt, 64)) {
		return false
	}
	if q.PwdHashAlgo == nil {
		return isHex(q.Magic, 64)
	}
	return (*q.PwdHashAlgo == "pbkdf2_sha256" || *q.PwdHashAlgo == "argon2id") && isHex(q.PwdHash, 64) &&
		q.PwdHashParams != nil && !strings.ContainsRune(*q.PwdHashParams, 0)
}

func webRepos(ctx context.Context, route string, q repoRequest) (any, error) {
	call := rpcclient.Call
	raw, err := call("get_emailuser", q.User)
	account, ok := raw.(map[string]any)
	if err != nil || !ok || account["is-active"] != true || account["email"] != q.User {
		return nil, errUnsupported
	}
	var repo any
	if q.Repo != "" {
		if repo, err = call("seafile_get_repo", q.Repo); err != nil {
			return nil, errUnsupported
		}
	}
	switch route {
	case "/w/repo-exists":
		return repo != nil, nil
	case "/w/repo-create":
		if !roleAllows(q.Roles, account["role"]) || !validName(q.Name) || repo != nil || (q.Repo != "" && !validKeys(q)) {
			return nil, errUnsupported
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		var id any
		if q.Password != "" {
			id, err = call("seafile_create_repo", q.Name, q.Desc, q.User, q.Password, q.EncVersion, q.PwdHashAlgo, q.PwdHashParams)
		} else if q.Repo == "" {
			id, err = call("seafile_create_repo", q.Name, q.Desc, q.User, nil, 2, nil, nil)
		} else {
			id, err = call("seafile_create_enc_repo", q.Repo, q.Name, q.Desc, q.User, q.Magic, q.RandomKey, q.Salt,
				q.EncVersion, q.PwdHash, q.PwdHashAlgo, q.PwdHashParams)
		}
		created, _ := id.(string)
		if err != nil || created == "" {
			return nil, errWriteFailed
		}
		out, err := webWrite(ctx, "/w/repo", writeRequest{User: q.User, Repo: created, Path: "/", Sync: !q.Web})
		if err != nil {
			return nil, errWriteFailed
		}
		return out, nil
	case "/w/repo-delete":
		info, _ := repo.(map[string]any)
		// Seahub decides about wikis, shared subfolders and read-only libraries.
		if info["id"] != q.Repo || q.Repo == "" || info["is-virtual"] != false || info["is-corrupted"] != false ||
			info["status"] != float64(0) || (info["repo-type"] != nil && info["repo-type"] != "") {
			return nil, errUnsupported
		}
		name, ok := info["name"].(string)
		owner, err := call("seafile_get_repo_owner", q.Repo)
		if err != nil || !ok || owner != q.User {
			return nil, errUnsupported
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		if _, err := call("seafile_destroy_repo", q.Repo); err != nil {
			return nil, errWriteFailed
		}
		return map[string]any{"name": name}, nil
	}
	return nil, errUnsupported
}
