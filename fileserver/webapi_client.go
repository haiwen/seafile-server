package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/haiwen/seafile-server/fileserver/utils"
)

// Requests a logged-in desktop client repeats while idle, plus starring.
type webItem struct {
	Repo string
	Path string
}

// webClientRead runs after webRead has confirmed that the caller is active.
func webClientRead(route string, q webRequest) (any, error) {
	call := rpcclient.Call
	switch route {
	case "/groups":
		return call("get_groups", q.User, 0)
	case "/email":
		// Seahub shows the default avatar for an account that no longer exists.
		raw, err := call("get_emailuser", q.Email)
		account, _ := raw.(map[string]any)
		return account["email"], err
	case "/files":
		// The webapi account may be unable to read these folders.
		out := make([]bool, len(q.Files))
		for i, file := range q.Files {
			if path.Clean(file) != file || strings.ContainsRune(file, 0) ||
				!(strings.Contains(file, "/avatars/") || strings.Contains(file, "/thumbnail/") || strings.Contains(file, "/media/custom/")) {
				return nil, errUnsupported
			}
			_, err := os.Stat(file)
			if err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			out[i] = err == nil
		}
		return out, nil
	case "/starred":
		return webStarred(q.Items)
	case "/star":
		// Seahub checks the library root, not the starred folder.
		if !utils.IsValidUUID(q.Repo) || !strings.HasPrefix(q.Path, "/") || strings.ContainsRune(q.Path, 0) || path.Clean(q.Path) != q.Path {
			return nil, errUnsupported
		}
		if _, err := folderPerm(q.Repo, "/", q.User); err != nil {
			return nil, err
		}
		if objectID("seafile_get_dir_id_by_path", q.Repo, q.Path) {
			return map[string]bool{"dir": true}, nil
		}
		if objectID("seafile_get_file_id_by_path", q.Repo, q.Path) {
			return map[string]bool{"dir": false}, nil
		}
	}
	return nil, errUnsupported
}

// webStarred describes starred items. Like Seahub it makes no permission check:
// an item stays listed after its library is deleted or no longer shared.
func webStarred(items []webItem) (any, error) {
	call := rpcclient.Call
	repos := map[string]any{}
	dirents := make([]any, len(items))
	for i, item := range items {
		repo, seen := repos[item.Repo]
		if !seen {
			raw, err := call("seafile_get_repo", item.Repo)
			if err != nil {
				return nil, err
			}
			if r, ok := raw.(map[string]any); ok {
				repo = map[string]any{"name": r["repo-name"], "encrypted": r["encrypted"], "mtime": r["last-modified"]}
			}
			repos[item.Repo] = repo
		}
		if repo == nil || item.Path == "/" {
			continue
		}
		raw, err := call("seafile_get_dirent_by_path", item.Repo, item.Path)
		if err != nil {
			return nil, err
		}
		if d, ok := raw.(map[string]any); ok {
			dirents[i] = map[string]any{"id": d["obj-id"], "mtime": d["mtime"]}
		}
	}
	return map[string]any{"repos": repos, "dirents": dirents}, nil
}

// webRepoTokens mirrors RepoTokensView: libraries that are missing or that the
// caller cannot read are left out. Every check precedes the first new token.
func webRepoTokens(w http.ResponseWriter, r *http.Request) {
	var q struct {
		User  string
		Repos []string
	}
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&q) != nil || q.User == "" {
		w.WriteHeader(503)
		return
	}
	if _, err := webRead(r.Context(), "/ping", webRequest{User: q.User}); err != nil {
		w.WriteHeader(503)
		return
	}
	call := rpcclient.Call
	readable := []string{}
	for _, id := range q.Repos {
		repo, err := call("seafile_get_repo", id)
		if err != nil || !utils.IsValidUUID(id) {
			w.WriteHeader(503)
			return
		}
		if repo == nil {
			continue
		}
		perm, err := call("check_permission_by_path", id, "/", q.User)
		if err == nil && (perm == nil || perm == "" || perm == "invisible") {
			continue
		}
		if err == nil {
			_, err = folderPerm(id, "/", q.User)
		}
		if err != nil {
			w.WriteHeader(503)
			return
		}
		readable = append(readable, id)
	}
	tokens := map[string]string{}
	for _, id := range readable {
		raw, err := call("seafile_generate_repo_token", id, q.User)
		token, _ := raw.(string)
		if err != nil || token == "" {
			w.WriteHeader(500)
			return
		}
		tokens[id] = token
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(tokens)
}
