package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/haiwen/seafile-server/fileserver/utils"
	log "github.com/sirupsen/logrus"
)

// The unprivileged TypeScript process must not have general access to the
// seaf-server socket. Only expose these specific operations on a separate
// socket inside the webapi image's private, setgid directory.
func startWebAPI() {
	const dir = "/run/seafile-native"
	if _, err := os.Stat("/opt/webapi/server.js"); err != nil {
		return
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode()&0027 != 0 || info.Mode()&os.ModeSetgid == 0 {
		log.Warn("Web API socket directory unavailable")
		return
	}
	path := dir + "/rpc.sock"
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Warn(err)
		return
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		log.Warn(err)
		return
	}
	if err = os.Chmod(path, 0660); err != nil {
		listener.Close()
		log.Warn(err)
		return
	}
	// The setgid directory should give the socket the webapi group; verify
	// rather than trusting directory creation alone.
	if st, err := os.Stat(path); err != nil {
		listener.Close()
		log.Warn(err)
		return
	} else if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Gid != info.Sys().(*syscall.Stat_t).Gid {
		listener.Close()
		log.Warn("Web API socket group mismatch")
		return
	}
	// WriteTimeout must cover the TS write budget (30s call timeout); the
	// socket is private to the webapi process, so a long window is safe here.
	server := http.Server{Handler: http.HandlerFunc(serveWebAPI), ReadTimeout: 3 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 30 * time.Second}
	go func() {
		if err := server.Serve(listener); err != nil {
			log.Warn(err)
		}
	}()
}

type webRequest struct {
	User       string
	Repo       string
	Path       string
	Sections   []string
	Filter     string
	Recursive  bool
	Thumbnails bool
	Size       int
	Email      string
	Files      []string
	Items      []webItem
}

func serveWebAPI(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/public", "/public-audit", "/public-save":
		servePublic(w, r)
		return
	case "/file-token", "/file-page", "/file-opened", "/zip", "/public-zip":
		serveWebFiles(w, r)
		return
	case "/w/repo-tokens":
		webRepoTokens(w, r)
		return
	case "/w/repo-create", "/w/repo-delete", "/w/repo-exists":
		serveWebRepos(w, r)
		return
	case "/links", "/link-check":
		serveWebLinks(w, r)
		return
	case "/w/share":
		serveWebShares(w, r)
		return
	case "/w/group":
		serveWebGroups(w, r)
		return
	case "/w/password":
		serveWebPassword(w, r)
		return
	case "/w/library":
		serveWebLibrary(w, r)
		return
	case "/w/admin":
		serveWebAdmin(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/w/") {
		serveWebWrite(w, r)
		return
	}
	if r.Method == "POST" && r.URL.Path == "/login" {
		webLogin(w, r)
		return
	}
	var req webRequest
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req) != nil ||
		req.User == "" || strings.ContainsRune(req.User, 0) {
		w.WriteHeader(400)
		return
	}
	out, err := webRead(r.Context(), r.URL.Path, req)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

var errUnsupported = errors.New("use Seahub")

func webRead(ctx context.Context, route string, q webRequest) (any, error) {
	call := rpcclient.Call
	raw, err := call("get_emailuser", q.User)
	account, ok := raw.(map[string]any)
	if err != nil || !ok || account["is-active"] != true || account["email"] != q.User {
		return nil, errUnsupported
	}
	switch route {
	case "/ping":
		return "pong", nil
	case "/account":
		total, err := call("get_user_quota", q.User)
		if err != nil {
			return nil, err
		}
		usage, err := call("seafile_get_user_quota_usage", q.User)
		return map[string]any{"is_staff": account["is-staff"], "total": total, "usage": usage}, err
	case "/libraries":
		out := map[string]any{}
		for _, section := range q.Sections {
			var raw any
			var err error
			switch section {
			case "mine":
				raw, err = call("seafile_list_owned_repos", q.User, 1, -1, -1)
			case "shared":
				raw, err = call("seafile_list_share_repos", q.User, "to_email", -1, -1)
			case "group":
				raw, err = call("get_group_repos_by_user", q.User)
			case "org":
				raw, err = call("list_inner_pub_repos")
			default:
				err = errUnsupported
			}
			if err != nil {
				return nil, err
			}
			if out[section], err = webLibraries(section, raw, account["role"]); err != nil {
				return nil, err
			}
		}
		return out, nil
	case "/login-event":
		event, _ := json.Marshal(map[string]any{"msg_type": "user-login", "user_name": q.User, "timestamp": time.Now().UTC().Format(time.DateTime), "org_id": -1})
		return call("publish_event", "seahub.stats", string(event))
	case "/file-id", "/dir-id", "/file-detail":
		if !utils.IsValidUUID(q.Repo) || !strings.HasPrefix(q.Path, "/") || strings.ContainsRune(q.Path, 0) || path.Clean(q.Path) != q.Path {
			return nil, errUnsupported
		}
		folder, method := q.Path, "seafile_get_dir_id_by_path"
		if route != "/dir-id" {
			folder, method = path.Dir(q.Path), "seafile_get_file_id_by_path"
		}
		perm, err := call("check_permission_by_path", q.Repo, folder, q.User)
		if err != nil || (perm != "r" && perm != "rw") {
			return nil, errUnsupported
		}
		raw, err := call(method, q.Repo, q.Path)
		id, ok := raw.(string)
		if err != nil || !ok || id == "" {
			return nil, errUnsupported
		}
		if route == "/file-detail" {
			return webFileDetail(q, id, perm)
		}
		return map[string]string{"id": id}, nil
	case "/thumbnail":
		return webThumbnail(ctx, q)
	case "/tree":
		return webTree(ctx, q)
	case "/history":
		if !utils.IsValidUUID(q.Repo) || !strings.HasPrefix(q.Path, "/") || strings.ContainsRune(q.Path, 0) {
			return nil, errUnsupported
		}
		perm, err := call("check_permission_by_path", q.Repo, "/", q.User)
		if err != nil || (perm != "r" && perm != "rw") {
			return nil, errUnsupported
		}
		raw, err := call("seafile_get_repo", q.Repo)
		repo, ok := raw.(map[string]any)
		if err != nil || !ok || repo["head-cmmt-id"] == nil {
			return nil, errUnsupported
		}
		file, err := call("seafile_get_file_id_by_commit_and_path", q.Repo, repo["head-cmmt-id"], q.Path)
		if err != nil || file == nil || file == "" {
			return nil, errUnsupported
		}
		return call("get_repo_history_limit", q.Repo)
	}
	return webClientRead(route, q)
}

// Never return an incomplete list: one library Seahub would format
// differently makes Seahub handle the entire response.
func webLibraries(section string, raw, role any) ([]map[string]any, error) {
	repos, ok := raw.([]any)
	if !ok && raw != nil {
		return nil, errUnsupported
	}
	// Other roles may not be allowed to see public libraries.
	if section == "org" && len(repos) > 0 && role != nil && role != "" && role != "default" {
		return nil, errUnsupported
	}
	out := make([]map[string]any, 0, len(repos))
	for _, item := range repos {
		repo, ok := item.(map[string]any)
		if !ok || repo["is-corrupted"] != false {
			return nil, errUnsupported
		}
		if repo["repo-type"] == "wiki" || (section == "mine" && repo["is-virtual"] == true) {
			continue
		}
		if _, ok := repo["name"].(string); !ok {
			return nil, errUnsupported
		}
		entry := map[string]any{}
		if section != "mine" {
			user, ok := repo["user"].(string)
			if strings.Contains(user, "@seafile_group") {
				if section != "shared" && section != "group" {
					return nil, errUnsupported
				}
				name, _, err := departmentOwner(user, "")
				if err != nil {
					return nil, err
				}
				entry["department"] = name
			}
			if !ok || (repo["permission"] != "r" && repo["permission"] != "rw") {
				return nil, errUnsupported
			}
		}
		for _, k := range []string{"id", "name", "version", "last-modify", "last-modifier", "size", "head-cmmt-id", "encrypted", "enc-version", "salt",
			"user", "permission", "share-type", "group-id", "group-name", "is-virtual", "origin-repo-id", "status"} {
			entry[k] = repo[k]
		}
		out = append(out, entry)
	}
	return out, nil
}

type treeEntry struct {
	Type       string `json:"type"`
	ID         string `json:"id"`
	Name       string `json:"name"`
	Parent     string `json:"parent_dir"`
	MTime      int64  `json:"mtime"`
	Permission string `json:"permission"`
	Modifier   any    `json:"modifier_email,omitempty"`
	Size       *int64 `json:"size,omitempty"`
}

func webTree(ctx context.Context, q webRequest) (any, error) {
	if !utils.IsValidUUID(q.Repo) || !strings.HasPrefix(q.Path, "/") || strings.ContainsRune(q.Path, 0) ||
		(q.Path != "/" && path.Clean(q.Path)+"/" != q.Path) {
		return nil, errUnsupported
	}
	call := rpcclient.Call
	perm, err := call("check_permission_by_path", q.Repo, q.Path, q.User)
	if err != nil || (perm != "r" && perm != "rw") {
		return nil, errUnsupported
	}
	rawPerm := perm
	status, err := call("get_repo_status", q.Repo)
	if err != nil {
		return nil, err
	}
	if status == float64(1) {
		perm = "r"
	}
	raw, err := call("seafile_get_dir_id_by_path", q.Repo, q.Path)
	root, ok := raw.(string)
	if err != nil || !ok || root == "" {
		return nil, errUnsupported
	}
	entries := make([]treeEntry, 0)
	visited := 0
	// Descend using the directory IDs from this snapshot, never IDs supplied
	// by the client. Each directory is read with the caller's permissions.
	var walk func(string, string, int) error
	const pageSize = 1000
	walk = func(parent, id string, depth int) error {
		if ctx.Err() != nil || depth > 128 {
			return errUnsupported
		}
		// The dir_id is immutable, so offset paging over it is stable.
		// Enforce the visited cap between chunks, not after one giant
		// materialized listing.
		for offset := 0; ; offset += pageSize {
			if ctx.Err() != nil {
				return errUnsupported
			}
			raw, err := call("list_dir_with_perm", q.Repo, parent, id, q.User, offset, pageSize)
			if err != nil {
				return err
			}
			items, ok := raw.([]any)
			if !ok && raw != nil {
				return errUnsupported
			}
			visited += len(items)
			if visited > 50000 {
				return errUnsupported
			}
			for _, item := range items {
				d, ok := item.(map[string]any)
				if !ok {
					return errUnsupported
				}
				permission, _ := d["permission"].(string)
				if permission != "r" && permission != "rw" {
					return errUnsupported
				}
				objID, _ := d["obj-id"].(string)
				name, _ := d["obj-name"].(string)
				mode, modeOK := d["mode"].(float64)
				mtime, timeOK := d["mtime"].(float64)
				if objID == "" || name == "" || strings.Contains(name, "/") || name == "." || name == ".." || !modeOK || !timeOK {
					return errUnsupported
				}
				entry := treeEntry{ID: objID, Name: name, Parent: parent, MTime: int64(mtime), Permission: permission}
				if int(mode)&0170000 == 0040000 {
					entry.Type = "dir"
					if q.Filter != "f" {
						entries = append(entries, entry)
					}
					// Depth first, like Seahub: a folder's content follows the folder.
					if q.Recursive {
						if err := walk(path.Join(parent, name), objID, depth+1); err != nil {
							return err
						}
					}
				} else if q.Filter != "d" {
					entry.Type = "file"
					size, ok := d["size"].(float64)
					if !ok || size > 9007199254740991 {
						return errUnsupported
					}
					n := int64(size)
					entry.Size = &n
					entry.Modifier = d["modifier"]
					entries = append(entries, entry)
				}
			}
			if len(items) < pageSize {
				break
			}
		}
		return nil
	}
	if err := walk(q.Path, root, 0); err != nil {
		return nil, err
	}
	result := map[string]any{"entries": entries, "oid": root, "permission": perm, "raw_permission": rawPerm}
	if q.Thumbnails {
		raw, err := call("seafile_get_repo", q.Repo)
		repo, ok := raw.(map[string]any)
		if err != nil || !ok {
			return nil, errUnsupported
		}
		result["encrypted"] = repo["encrypted"]
	}
	return result, nil
}

func webFileDetail(q webRequest, id string, perm any) (any, error) {
	call := rpcclient.Call
	raw, err := call("seafile_get_repo", q.Repo)
	repo, ok := raw.(map[string]any)
	if err != nil || !ok || repo["is-virtual"] != false || repo["is-corrupted"] != false || repo["version"] != float64(1) {
		return nil, errUnsupported
	}
	status, err := call("get_repo_status", q.Repo)
	if err != nil {
		return nil, err
	}
	if status == float64(1) {
		perm = "r"
	}
	raw, err = call("seafile_get_dirent_by_path", q.Repo, q.Path)
	entry, ok := raw.(map[string]any)
	if err != nil || !ok || entry["obj-id"] != id || entry["obj-name"] != path.Base(q.Path) {
		return nil, errUnsupported
	}
	mode, ok := entry["mode"].(float64)
	if !ok || int(mode)&0170000 != 0100000 {
		return nil, errUnsupported
	}
	size, err := call("seafile_get_file_size", q.Repo, 1, id)
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "permission": perm, "mtime": entry["mtime"], "modifier": entry["modifier"], "size": size}, nil
}

// Only resolve a cache key from the current, authorized file. The web process
// cannot request a thumbnail by object ID or choose a filesystem location.
func webThumbnail(ctx context.Context, q webRequest) (any, error) {
	if !utils.IsValidUUID(q.Repo) || q.Size < 1 || q.Size > 4096 ||
		!strings.HasPrefix(q.Path, "/") || path.Clean(q.Path) != q.Path || strings.ContainsRune(q.Path, 0) {
		return nil, errUnsupported
	}
	if _, err := folderPerm(q.Repo, q.Path, q.User); err != nil {
		return nil, errUnsupported
	}
	raw, err := rpcclient.Call("seafile_get_repo", q.Repo)
	repo, ok := raw.(map[string]any)
	if err != nil || !ok || repo["encrypted"] != false || repo["is-corrupted"] != false {
		return nil, errUnsupported
	}
	raw, err = rpcclient.Call("seafile_get_file_id_by_path", q.Repo, q.Path)
	id, ok := raw.(string)
	if err != nil || !ok {
		return nil, errUnsupported
	}
	return thumbnail(ctx, repo, id, q.Path, q.Size)
}

// Callers resolve id from a permitted file, never from a request parameter.
func cachedThumbnail(id string, size int) (any, error) {
	if !utils.IsObjectIDValid(id) || size < 1 || size > 4096 {
		return nil, errUnsupported
	}
	f, err := os.OpenInRoot("/opt/seafile/seahub-data/thumbnail", strconv.Itoa(size)+"/"+id)
	if err != nil {
		return nil, errUnsupported
	}
	defer f.Close()
	const maxBytes = 1 << 20
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBytes {
		return nil, errUnsupported
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, errUnsupported
	}
	return map[string]any{"data": data, "mtime": info.ModTime().Unix()}, nil
}
