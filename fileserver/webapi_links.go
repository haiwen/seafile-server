package main

import (
	"encoding/json"
	"net/http"
	"path"
	"strings"

	"github.com/haiwen/seafile-server/fileserver/utils"
)

// Share and upload links for webapi. The rows live in Seahub's database, so
// nothing here changes anything: a denial always leaves the request to Seahub.
type linkRequest struct {
	User   string
	Roles  map[string]bool // Seahub's role permission for the view, if it has one
	Items  []webItem
	Op     string
	Perm   string // permission of the link itself
	Emails []string
}

func serveWebLinks(w http.ResponseWriter, r *http.Request) {
	var q linkRequest
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&q) != nil ||
		q.User == "" || strings.ContainsRune(q.User, 0) {
		w.WriteHeader(503)
		return
	}
	out, err := webLinks(r.URL.Path, q)
	replyWebWrite(w, out, err)
}

// roleAllows mirrors get_enabled_role_permissions_by_role.
func roleAllows(roles map[string]bool, role any) bool {
	name, _ := role.(string)
	if allowed, known := roles[name]; known {
		return allowed
	}
	return roles["default"]
}

// linkPermAllowed is the rule both creating and changing a share link follow.
func linkPermAllowed(perm any, link string) bool {
	return perm == "rw" || (perm == "r" && (link == "" || link == "view_download" || link == "view_only"))
}

func webLinks(route string, q linkRequest) (any, error) {
	raw, err := rpcclient.Call("get_emailuser", q.User)
	account, ok := raw.(map[string]any)
	if err != nil || !ok || account["is-active"] != true || account["email"] != q.User ||
		(q.Roles != nil && !roleAllows(q.Roles, account["role"])) {
		return nil, errUnsupported
	}
	repos := map[string]map[string]any{}
	out := make([]map[string]any, len(q.Items))
	for i, item := range q.Items {
		if out[i], err = describeLink(repos, item, q.User); err != nil {
			return nil, err
		}
	}
	if route == "/links" {
		return out, nil
	}
	if len(out) != 1 || out[0]["repo"] == nil || out[0]["id"] == nil {
		return nil, errUnsupported
	}
	item, info := q.Items[0], out[0]
	repo, dir := repos[item.Repo], info["dir"] == true
	switch q.Op {
	case "share": // Seahub ignores a read-only library status here.
		if repo["encrypted"] != false || !linkPermAllowed(info["perm"], q.Perm) {
			return nil, errUnsupported
		}
	case "download":
		if _, err := folderPerm(item.Repo, item.Path, q.User); err != nil || repo["encrypted"] != false {
			return nil, errUnsupported
		}
	case "update":
		folder := item.Path
		if !dir {
			folder = path.Dir(folder)
		}
		if perm, err := folderPerm(item.Repo, folder, q.User); err != nil || !linkPermAllowed(perm, q.Perm) {
			return nil, errUnsupported
		}
	case "upload":
		if !dir || requireRW(item.Repo, q.User, item.Path) != nil {
			return nil, errUnsupported
		}
	case "admin":
		if repo["owner"] != q.User {
			return nil, errUnsupported
		}
	default:
		return nil, errUnsupported
	}
	users := []string{}
	for _, email := range q.Emails {
		if email == "" {
			continue
		}
		known, err := rpcclient.Call("get_emailuser", email)
		if err != nil {
			return nil, errUnsupported
		}
		if known != nil {
			users = append(users, email)
		}
	}
	info["users"] = users
	return info, nil
}

// describeLink tells what a link points at now. A missing library or entry is
// null, but a failed call is an error: links to missing entries get deleted.
func describeLink(repos map[string]map[string]any, item webItem, user string) (map[string]any, error) {
	call := rpcclient.Call
	if !utils.IsValidUUID(item.Repo) || !strings.HasPrefix(item.Path, "/") || strings.ContainsRune(item.Path, 0) ||
		path.Clean(item.Path) != item.Path {
		return nil, errUnsupported
	}
	repo, seen := repos[item.Repo]
	if !seen {
		raw, err := call("seafile_get_repo", item.Repo)
		if err != nil {
			return nil, errUnsupported
		}
		if raw != nil {
			repo, _ = raw.(map[string]any)
			if _, ok := repo["repo-name"].(string); !ok || repo["id"] != item.Repo || repo["is-corrupted"] != false {
				return nil, errUnsupported
			}
			if repo["owner"], err = call("seafile_get_repo_owner", item.Repo); err != nil {
				return nil, errUnsupported
			}
		}
		repos[item.Repo] = repo
	}
	// Seahub shows an empty permission when this fails.
	perm, err := call("check_permission_by_path", item.Repo, item.Path, user)
	if err != nil {
		perm = ""
	}
	out := map[string]any{"repo": nil, "id": nil, "perm": perm}
	if repo == nil {
		return out, nil
	}
	out["repo"] = map[string]any{"name": repo["repo-name"], "virtual": repo["is-virtual"], "owned": repo["owner"] != nil && repo["owner"] != ""}
	if item.Path == "/" {
		id, err := call("seafile_get_dir_id_by_path", item.Repo, "/")
		if s, _ := id.(string); err != nil || s == "" {
			return nil, errUnsupported
		}
		out["id"], out["dir"] = id, true
		return out, nil
	}
	raw, err := call("seafile_get_dirent_by_path", item.Repo, item.Path)
	if err != nil {
		return nil, errUnsupported
	}
	if raw != nil {
		entry, _ := raw.(map[string]any)
		mode, ok := entry["mode"].(float64)
		id, _ := entry["obj-id"].(string)
		if !ok || id == "" {
			return nil, errUnsupported
		}
		out["id"], out["dir"], out["size"] = id, int(mode)&0170000 == 0040000, entry["size"]
	}
	return out, nil
}
