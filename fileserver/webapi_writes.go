package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/haiwen/seafile-server/fileserver/utils"
	log "github.com/sirupsen/logrus"
	"golang.org/x/text/unicode/norm"
)

// Transfer links and simple dirent writes for webapi.
// Every operation repeats Seahub's checks with the caller's identity and
// returns errUnsupported on any denial, so Seahub renders the exact error.
// Checks always finish before the first mutation, so a fallback never
// repeats a write.
type writeRequest struct {
	User    string
	Repo    string
	Path    string
	Name    string
	Names   []string
	Op      string
	Kind    string
	OneTime bool
	Sync    bool
	IP      string
	Agent   string
	Desc    *string
	DstRepo string
	Dst     string
}

// errWriteFailed means a mutation may have started, so Seahub must not retry it.
var errWriteFailed = errors.New("write failed")

func serveWebWrite(w http.ResponseWriter, r *http.Request) {
	var q writeRequest
	// 503 (not 400) for malformed or unclean requests: nothing has mutated
	// yet, so TS must fall back to Seahub instead of failing the write.
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q) != nil ||
		q.User == "" || strings.ContainsRune(q.User+q.Path+q.Name+q.Agent+q.Dst, 0) || !utils.IsValidUUID(q.Repo) ||
		!strings.HasPrefix(q.Path, "/") || path.Clean(q.Path) != q.Path {
		w.WriteHeader(503)
		return
	}
	out, err := webWrite(r.Context(), r.URL.Path, q)
	replyWebWrite(w, out, err)
}

func replyWebWrite(w http.ResponseWriter, out any, err error) {
	if err != nil {
		code := 503
		if errors.Is(err, errWriteFailed) {
			code = 500
		}
		w.WriteHeader(code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(out); err != nil {
		log.Warnf("webapi write response encode failed: %v", err)
	}
}

// folderPerm mirrors seahub.views.check_folder_permission.
func folderPerm(repo, p, user string) (string, error) {
	perm, err := rpcclient.Call("check_permission_by_path", repo, p, user)
	if err != nil || (perm != "r" && perm != "rw") {
		return "", errUnsupported
	}
	status, err := rpcclient.Call("get_repo_status", repo)
	if err != nil {
		return "", errUnsupported
	}
	if status == float64(1) {
		return "r", nil
	}
	return perm.(string), nil
}

func requireRW(repo, user string, paths ...string) error {
	for _, p := range paths {
		if perm, err := folderPerm(repo, p, user); err != nil || perm != "rw" {
			return errUnsupported
		}
	}
	return nil
}

func objectID(method, repo, p string) bool {
	id, err := rpcclient.Call(method, repo, p)
	s, _ := id.(string)
	return err == nil && s != ""
}

// pySplitext is Python's os.path.splitext for a name without "/".
func pySplitext(name string) (string, string) {
	dot := strings.LastIndex(name, ".")
	if dot > 0 && strings.Trim(name[:dot], ".") != "" {
		return name[:dot], name[dot:]
	}
	return name, ""
}

// direntNames mirrors seahub.utils.list_obj_names_in_dir.
func direntNames(repo, parent string) (map[string]bool, error) {
	call := rpcclient.Call
	raw, err := call("seafile_get_commit_list", repo, 0, 1)
	commits, _ := raw.([]any)
	if err != nil || len(commits) == 0 {
		return nil, errUnsupported
	}
	head, _ := commits[0].(map[string]any)
	dir, err := call("seafile_get_dir_id_by_commit_and_path", repo, head["id"], parent)
	if err != nil || dir == nil {
		return nil, errUnsupported
	}
	names := map[string]bool{}
	// Page through the immutable head-commit dir snapshot in chunks.
	for offset := 0; ; offset += 1000 {
		raw, err := call("seafile_list_dir", repo, dir, offset, 1000)
		if err != nil {
			return nil, errUnsupported
		}
		items, _ := raw.([]any)
		for _, item := range items {
			d, _ := item.(map[string]any)
			n, _ := d["obj-name"].(string)
			names[n] = true
		}
		if len(items) < 1000 {
			break
		}
	}
	return names, nil
}

// freeName mirrors seahub.utils.get_no_duplicate_obj_name.
func freeName(names map[string]bool, name string) string {
	base, ext := pySplitext(name)
	candidate := name
	for i := 1; names[candidate]; i++ {
		candidate = base + " (" + strconv.Itoa(i) + ")" + ext
	}
	return candidate
}

// uniqueName mirrors seahub.utils.check_filename_with_rename.
func uniqueName(repo, parent, name string) (string, error) {
	names, err := direntNames(repo, parent)
	if err != nil {
		return "", err
	}
	return freeName(names, name), nil
}

func validName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 255 || strings.ContainsAny(name, "/\\") {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	for _, r := range name {
		if r >= 0x1F300 && r <= 0x1FAD6 {
			return false
		}
	}
	ok, err := rpcclient.Call("seafile_is_valid_filename", "fake_repo_id", name)
	return err == nil && ok == float64(1)
}

func dirent(repo, p string) map[string]any {
	raw, _ := rpcclient.Call("seafile_get_dirent_by_path", repo, p)
	d, _ := raw.(map[string]any)
	return d
}

// cleanNames rejects a batch that names anything but distinct direct children:
// the RPCs NFC-normalize names, so another form could reach a different entry.
func cleanNames(names []string) bool {
	seen := map[string]bool{}
	for _, n := range names {
		if n == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\x00") || !norm.NFC.IsNormalString(n) || seen[n] {
			return false
		}
		seen[n] = true
	}
	return len(names) > 0
}

// inside reports whether dst is one of the named entries of dir or lies below it.
func inside(dst, dir string, names []string) bool {
	for _, n := range names {
		if p := path.Join(dir, n); dst == p || strings.HasPrefix(dst, p+"/") {
			return true
		}
	}
	return false
}

// webBatch deletes entries of one folder, or moves or copies them within the
// library. Every entry is checked before the single RPC, which commits once.
func webBatch(ctx context.Context, q writeRequest, repo map[string]any) (any, error) {
	call := rpcclient.Call
	perm, err := folderPerm(q.Repo, q.Path, q.User)
	if err != nil || (q.Op != "copy" && perm != "rw") || !cleanNames(q.Names) || !norm.NFC.IsNormalString(q.Path) ||
		repo["version"] != float64(1) || repo["is-corrupted"] != false {
		return nil, errUnsupported
	}
	if q.Op != "delete" && (!strings.HasPrefix(q.Dst, "/") || path.Clean(q.Dst) != q.Dst || !norm.NFC.IsNormalString(q.Dst) ||
		(q.Op == "move" && q.Dst == q.Path) || inside(q.Dst, q.Path, q.Names) ||
		!objectID("seafile_get_dir_id_by_path", q.Repo, q.Dst) || requireRW(q.Repo, q.User, q.Dst) != nil) {
		return nil, errUnsupported
	}
	dir, err := call("seafile_get_dir_id_by_path", q.Repo, q.Path)
	if err != nil || dir == nil {
		return nil, errUnsupported
	}
	entries := map[string]map[string]any{}
	for offset := 0; ; offset += 1000 {
		raw, err := call("list_dir_with_perm", q.Repo, q.Path, dir, q.User, offset, 1000)
		if err != nil || ctx.Err() != nil {
			return nil, errUnsupported
		}
		items, _ := raw.([]any)
		for _, item := range items {
			d, _ := item.(map[string]any)
			n, _ := d["obj-name"].(string)
			entries[n] = d
		}
		if len(items) < 1000 {
			break
		}
	}
	var total int64
	for _, n := range q.Names {
		d := entries[n]
		mode, ok := d["mode"].(float64)
		if !ok || (d["is-locked"] != nil && d["is-locked"] != false) {
			return nil, errUnsupported
		}
		size, isDir := d["size"], int(mode)&0170000 == 0040000
		if isDir && d["permission"] != "rw" && (q.Op != "copy" || d["permission"] != "r") {
			return nil, errUnsupported
		}
		if q.Op == "copy" {
			if isDir {
				if size, err = call("seafile_get_dir_size", repo["store-id"], 1, d["obj-id"]); err != nil {
					return nil, errUnsupported
				}
			}
			bytes, ok := size.(float64)
			if !ok || bytes < 0 {
				return nil, errUnsupported
			}
			total += int64(bytes)
		}
	}
	from, _ := json.Marshal(q.Names)
	method, args := "seafile_del_file", []any{q.Repo, q.Path, string(from), q.User}
	switch q.Op {
	case "delete":
	case "move": // The RPC renames on collision, replace=0.
		method, args = "seafile_move_file", []any{q.Repo, q.Path, string(from), q.Repo, q.Dst, string(from), 0, q.User, 0, 1}
	case "copy":
		quota, err := call("check_quota", q.Repo, total)
		if err != nil || quota != float64(0) {
			return nil, errUnsupported
		}
		taken, err := direntNames(q.Repo, q.Dst)
		if err != nil {
			return nil, errUnsupported
		}
		names := make([]string, len(q.Names))
		for i, n := range q.Names {
			if names[i] = freeName(taken, n); len(names[i]) > 255 {
				return nil, errUnsupported
			}
		}
		to, _ := json.Marshal(names)
		method, args = "seafile_copy_file", []any{q.Repo, q.Path, string(from), q.Repo, q.Dst, string(to), q.User, 0, 1}
	default:
		return nil, errUnsupported
	}
	if ctx.Err() != nil {
		return nil, errWriteFailed
	}
	if result, err := call(method, args...); err != nil || result == nil || result == float64(-1) {
		return nil, errWriteFailed
	}
	return map[string]any{"commit_id": repo["head-cmmt-id"]}, nil
}

func webWrite(ctx context.Context, route string, q writeRequest) (any, error) {
	call := rpcclient.Call
	raw, err := call("get_emailuser", q.User)
	account, ok := raw.(map[string]any)
	if err != nil || !ok || account["is-active"] != true || account["email"] != q.User {
		return nil, errUnsupported
	}
	raw, err = call("seafile_get_repo", q.Repo)
	repo, ok := raw.(map[string]any)
	if err != nil || !ok || repo["id"] != q.Repo {
		return nil, errUnsupported
	}
	parent := path.Dir(q.Path)
	switch route {
	case "/w/token":
		var obj string
		switch q.Op {
		case "upload", "update", "upload-blks-api", "update-blks-api":
			if !objectID("seafile_get_dir_id_by_path", q.Repo, q.Path) || requireRW(q.Repo, q.User, q.Path) != nil {
				return nil, errUnsupported
			}
			quota, err := call("check_quota", q.Repo, 0)
			if err != nil || quota != float64(0) {
				return nil, errUnsupported
			}
			b, _ := json.Marshal(map[string]string{"parent_dir": q.Path})
			obj = string(b)
		case "download":
			if q.Path == "/" {
				return nil, errUnsupported
			}
			if _, err := folderPerm(q.Repo, parent, q.User); err != nil {
				return nil, errUnsupported
			}
			id, err := call("seafile_get_file_id_by_path", q.Repo, q.Path)
			obj, _ = id.(string)
			if err != nil || obj == "" {
				return nil, errUnsupported
			}
		default:
			return nil, errUnsupported
		}
		onetime := 0
		if q.OneTime {
			onetime = 1
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		token, err := call("seafile_web_get_access_token", q.Repo, obj, q.Op, q.User, onetime)
		if s, _ := token.(string); err != nil || s == "" {
			return nil, errUnsupported
		}
		if q.Op == "download" {
			event, _ := json.Marshal(map[string]string{"msg_type": "file-download-api", "user_name": q.User,
				"ip": q.IP, "user_agent": q.Agent, "repo_id": q.Repo, "file_path": q.Path})
			_, _ = call("publish_event", "seahub.audit", string(event))
		}
		return map[string]any{"token": token, "oid": obj}, nil
	case "/w/repo":
		perm, err := folderPerm(q.Repo, "/", q.User)
		if err != nil {
			return nil, errUnsupported
		}
		raw, _ := call("check_permission_by_path", q.Repo, "/", q.User)
		share, _ := call("check_permission", q.Repo, q.User)
		owner, _ := call("seafile_get_repo_owner", q.Repo)
		size, err := call("seafile_server_repo_size", q.Repo)
		if err != nil {
			return nil, errUnsupported
		}
		commit, err := call("seafile_get_commit", q.Repo, repo["version"], repo["head-cmmt-id"])
		head, ok := commit.(map[string]any)
		if err != nil || !ok {
			return nil, errUnsupported
		}
		out := map[string]any{"repo": repo, "perm": perm, "raw_perm": raw, "share_perm": share,
			"owner": owner, "server_size": size, "ctime": head["ctime"], "root": head["root-id"]}
		if q.Sync {
			token, err := call("seafile_generate_repo_token", q.Repo, q.User)
			if err != nil {
				return nil, errUnsupported
			}
			out["token"] = token
		}
		return out, nil
	case "/w/mkdir":
		if q.Path == "/" || !objectID("seafile_get_dir_id_by_path", q.Repo, parent) ||
			requireRW(q.Repo, q.User, parent) != nil || !validName(path.Base(q.Path)) {
			return nil, errUnsupported
		}
		base := path.Base(q.Path)
		var name string
		for retry := 0; retry < 10; retry++ {
			if ctx.Err() != nil {
				return nil, errWriteFailed
			}
			if !objectID("seafile_get_dir_id_by_path", q.Repo, parent) ||
				requireRW(q.Repo, q.User, parent) != nil {
				return nil, errUnsupported
			}
			if name, err = uniqueName(q.Repo, parent, base); err != nil || !validName(name) {
				return nil, errUnsupported
			}
			if _, err = call("seafile_post_dir", q.Repo, parent, name, q.User); err == nil {
				break
			}
			if !strings.Contains(err.Error(), "file already exists") {
				return nil, errWriteFailed
			}
		}
		if err != nil {
			// Every attempt lost the exists race; nothing was posted.
			return nil, errUnsupported
		}
		d := dirent(q.Repo, path.Join(parent, name))
		if d == nil {
			return nil, errWriteFailed
		}
		return map[string]any{"name": name, "dirent": d}, nil
	case "/w/mkdir-parents":
		if q.Path == "/" || requireRW(q.Repo, q.User, "/") != nil {
			return nil, errUnsupported
		}
		for p := q.Path; p != "/"; p = path.Dir(p) {
			if !validName(path.Base(p)) || objectID("seafile_get_file_id_by_path", q.Repo, p) {
				return nil, errUnsupported
			}
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		if ret, err := call("seafile_mkdir_with_parents", q.Repo, "/", q.Path[1:], q.User); err != nil || ret != float64(0) {
			return nil, errWriteFailed
		}
		return map[string]any{"name": path.Base(q.Path), "dirent": nil}, nil
	case "/w/move", "/w/copy":
		move, cross, dst := route == "/w/move", q.DstRepo != q.Repo, repo
		if cross {
			if !utils.IsValidUUID(q.DstRepo) {
				return nil, errUnsupported
			}
			raw, err := call("seafile_get_repo", q.DstRepo)
			dst, ok = raw.(map[string]any)
			if err != nil || !ok || dst["id"] != q.DstRepo || repo["encrypted"] != false || dst["encrypted"] != false {
				return nil, errUnsupported
			}
		}
		for _, r := range []map[string]any{repo, dst} {
			if r["is-virtual"] != false || r["is-corrupted"] != false || r["version"] != float64(1) {
				return nil, errUnsupported
			}
		}
		// Seahub answers a move from "/" to "/" of the same library without moving anything.
		// The RPC NFC-normalizes both paths, so any other form would miss its file.
		if !strings.HasPrefix(q.Dst, "/") || path.Clean(q.Dst) != q.Dst || (move && !cross && parent == "/" && q.Dst == "/") ||
			!norm.NFC.IsNormalString(q.Path) || !norm.NFC.IsNormalString(q.Dst) ||
			!objectID("seafile_get_dir_id_by_path", q.DstRepo, q.Dst) || requireRW(q.DstRepo, q.User, q.Dst) != nil {
			return nil, errUnsupported
		}
		if perm, err := folderPerm(q.Repo, parent, q.User); err != nil || (move && perm != "rw") {
			return nil, errUnsupported
		}
		// Seahub words the answer for a missing source.
		if !objectID("seafile_get_file_id_by_path", q.Repo, q.Path) {
			return nil, errUnsupported
		}
		size, ok := dirent(q.Repo, q.Path)["size"].(float64)
		// Large cross-library copies can outlast the 30s write budget.
		if !ok || size < 0 || (cross && size > 100<<20) {
			return nil, errUnsupported
		}
		if cross || !move {
			quota, err := call("check_quota", q.DstRepo, int64(size))
			if err != nil || quota != float64(0) {
				return nil, errUnsupported
			}
		}
		name, err := uniqueName(q.DstRepo, q.Dst, path.Base(q.Path))
		if err != nil || len(name) > 255 {
			return nil, errUnsupported
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		from, _ := json.Marshal([]string{path.Base(q.Path)})
		to, _ := json.Marshal([]string{name})
		method, args := "seafile_copy_file", []any{q.Repo, parent, string(from), q.DstRepo, q.Dst, string(to)}
		if move {
			method, args = "seafile_move_file", append(args, 0) // replace
		}
		// need_progress=0, synchronous=1: no background task.
		result, err := call(method, append(args, q.User, 0, 1)...)
		if err != nil || result == nil {
			return nil, errWriteFailed
		}
		return map[string]any{"name": name, "dirent": nil}, nil
	case "/w/batch":
		return webBatch(ctx, q, repo)
	case "/w/create":
		if q.Path == "/" || !objectID("seafile_get_dir_id_by_path", q.Repo, parent) ||
			requireRW(q.Repo, q.User, parent) != nil || !validName(path.Base(q.Path)) {
			return nil, errUnsupported
		}
		name, err := uniqueName(q.Repo, parent, path.Base(q.Path))
		if err != nil || !validName(name) {
			return nil, errUnsupported
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		if _, err := call("seafile_post_empty_file", q.Repo, parent, name, q.User); err != nil {
			return nil, errWriteFailed
		}
		d := dirent(q.Repo, path.Join(parent, name))
		if d == nil {
			return nil, errWriteFailed
		}
		return map[string]any{"name": name, "dirent": d}, nil
	case "/w/rename", "/w/delete":
		method, checks := "seafile_get_file_id_by_path", []string{parent}
		if q.Kind == "dir" {
			method, checks = "seafile_get_dir_id_by_path", []string{parent, q.Path}
		} else if q.Kind != "file" {
			return nil, errUnsupported
		}
		if q.Path == "/" || !objectID(method, q.Repo, q.Path) || requireRW(q.Repo, q.User, checks...) != nil {
			return nil, errUnsupported
		}
		old := path.Base(q.Path)
		if route == "/w/delete" {
			if ctx.Err() != nil {
				return nil, errWriteFailed
			}
			names, _ := json.Marshal([]string{old})
			if _, err := call("seafile_del_file", q.Repo, parent, string(names), q.User); err != nil {
				return nil, errWriteFailed
			}
			return map[string]any{"commit_id": repo["head-cmmt-id"]}, nil
		}
		if q.Name == old || !validName(q.Name) {
			return nil, errUnsupported
		}
		name, err := uniqueName(q.Repo, parent, q.Name)
		if err != nil || !validName(name) {
			return nil, errUnsupported
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		if _, err := call("seafile_rename_file", q.Repo, parent, old, name, q.User); err != nil {
			return nil, errWriteFailed
		}
		d := dirent(q.Repo, path.Join(parent, name))
		if d == nil {
			return nil, errWriteFailed
		}
		return map[string]any{"name": name, "dirent": d}, nil
	case "/w/repo-rename":
		owner, err := call("seafile_get_repo_owner", q.Repo)
		if err != nil || owner != q.User || repo["status"] != float64(0) || !validName(q.Name) {
			return nil, errUnsupported
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		if ret, err := call("seafile_edit_repo", q.Repo, q.Name, q.Desc, q.User); err != nil || ret != float64(0) {
			return nil, errWriteFailed
		}
		return "success", nil
	}
	return nil, errUnsupported
}
