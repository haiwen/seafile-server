package main

import (
	"context"
	"encoding/json"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/haiwen/seafile-server/fileserver/utils"
	"golang.org/x/text/unicode/norm"
)

// What the web app reads and changes around one library: its details, its
// history and trash, and transfers between libraries. As in webapi_writes.go,
// checks finish before the first mutation, and errWriteFailed means Seahub
// must not repeat the request.
type libraryRequest struct {
	User     string
	Op       string
	Repo     string
	Path     string
	Paths    []string
	Commit   string
	Start    int
	Count    int
	Days     int
	Time     int64
	Scan     *string
	Password string
	DstRepo  string
	Dst      string
	Kind     string // of the dirent copy-move-task names: file or dir
	Task     string
	// Rows of Seahub's extra permission tables for this library.
	Admin       bool
	AdminGroups []int
}

func serveWebLibrary(w http.ResponseWriter, r *http.Request) {
	var q libraryRequest
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q) != nil || !q.clean() {
		w.WriteHeader(503)
		return
	}
	out, err := webLibrary(r.Context(), q)
	replyWebWrite(w, out, err)
}

func cleanPath(p string) bool {
	return strings.HasPrefix(p, "/") && path.Clean(p) == p && !strings.ContainsRune(p, 0) && norm.NFC.IsNormalString(p)
}

func (q libraryRequest) clean() bool {
	if q.User == "" || strings.ContainsRune(q.User+q.Password, 0) || (q.Scan != nil && strings.ContainsRune(*q.Scan, 0)) {
		return false
	}
	switch q.Op {
	case "deleted":
		return true
	case "task", "cancel":
		return utils.IsValidUUID(q.Task)
	}
	return len(q.Repo) == 36 && strings.ToLower(q.Repo) == q.Repo && utils.IsValidUUID(q.Repo) && cleanPath(q.Path) &&
		(q.Commit == "" || isHex(&q.Commit, 40))
}

// pick copies the fields webapi needs from a list of RPC objects.
func pick(raw any, keys ...string) ([]map[string]any, error) {
	items, ok := raw.([]any)
	if !ok && raw != nil {
		return nil, errUnsupported
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		d, ok := item.(map[string]any)
		if !ok {
			return nil, errUnsupported
		}
		entry := map[string]any{}
		for _, k := range keys {
			entry[k] = d[k]
		}
		out = append(out, entry)
	}
	return out, nil
}

// relatedUsers mirrors get_shared_users_by_repo plus the owner, in Seahub's order.
func relatedUsers(repo, owner string) ([]string, error) {
	call := rpcclient.Call
	users := []string{}
	raw, err := call("get_shared_users_by_repo", repo)
	if err != nil {
		return nil, errUnsupported
	}
	shares, _ := raw.([]any)
	for _, item := range shares {
		share, _ := item.(map[string]any)
		user, _ := share["user"].(string)
		users = append(users, user)
	}
	raw, err = call("seafile_get_shared_groups_by_repo", repo)
	if err != nil {
		return nil, errUnsupported
	}
	if ids, _ := raw.(string); strings.TrimSpace(ids) != "" {
		raw, err = call("get_groups_members", "["+strings.Join(strings.Fields(ids), ", ")+"]")
		if err != nil {
			return nil, errUnsupported
		}
		members, _ := raw.([]any)
		for _, item := range members {
			member, _ := item.(map[string]any)
			if user, _ := member["user-name"].(string); !slices.Contains(users, user) {
				users = append(users, user)
			}
		}
	}
	if !slices.Contains(users, owner) {
		users = append(users, owner)
	}
	if slices.Contains(users, "") {
		return nil, errUnsupported
	}
	return users, nil
}

func webLibrary(ctx context.Context, q libraryRequest) (any, error) {
	call := rpcclient.Call
	raw, err := call("get_emailuser", q.User)
	account, ok := raw.(map[string]any)
	if err != nil || !ok || account["is-active"] != true || account["email"] != q.User {
		return nil, errUnsupported
	}
	switch q.Op {
	case "deleted":
		raw, err := call("get_trash_repos_by_owner", q.User)
		if err != nil {
			return nil, errUnsupported
		}
		return pick(raw, "repo-id", "repo-name", "head-id", "encrypted", "del-time", "size")
	case "task": // Reading a finished task removes it, so this counts as a mutation.
		task, err := call("get_copy_task", q.Task)
		if err != nil {
			return nil, errWriteFailed
		}
		if task == nil {
			return nil, errUnsupported
		}
		return task, nil
	case "cancel":
		result, err := call("cancel_copy_task", q.Task)
		if err != nil {
			return nil, errWriteFailed
		}
		if result != float64(0) { // There is no such running task.
			return nil, errUnsupported
		}
		return true, nil
	case "undelete":
		owner, err := call("get_trash_repo_owner", q.Repo)
		if err != nil || owner != q.User {
			return nil, errUnsupported
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		if result, err := call("restore_repo_from_trash", q.Repo); err != nil || result != float64(0) {
			return nil, errWriteFailed
		}
		raw, err := call("seafile_get_repo", q.Repo)
		repo, _ := raw.(map[string]any)
		name, ok := repo["name"].(string)
		if err != nil || !ok {
			return nil, errWriteFailed
		}
		users, err := relatedUsers(q.Repo, q.User)
		if err != nil {
			return nil, errWriteFailed
		}
		return map[string]any{"name": name, "users": users}, nil
	}
	raw, err = call("seafile_get_repo", q.Repo)
	repo, ok := raw.(map[string]any)
	if err != nil || !ok || repo["id"] != q.Repo || repo["is-corrupted"] != false || repo["version"] != float64(1) {
		return nil, errUnsupported
	}
	raw, err = call("seafile_get_repo_owner", q.Repo)
	owner, _ := raw.(string)
	if err != nil || owner == "" {
		return nil, errUnsupported
	}
	department, staff, err := departmentOwner(owner, q.User)
	if err != nil {
		return nil, err
	}
	if department != "" {
		switch q.Op {
		case "admin", "clean", "transfer":
			return nil, errUnsupported
		}
	}
	admin := func() bool {
		return staff || owner == q.User || sharedAdmin(shareRequest{User: q.User, Repo: q.Repo, Admin: q.Admin, AdminGroups: q.AdminGroups})
	}

	// These have their own permission rule.
	switch q.Op {
	case "share":
		perm, err := call("check_permission", q.Repo, q.User)
		if err != nil || (perm != "r" && perm != "rw") {
			return nil, errUnsupported
		}
		return map[string]any{"perm": perm}, nil
	case "admin":
		if !admin() {
			return nil, errUnsupported
		}
		return true, nil
	case "limit", "limit-set":
		if (!staff && owner != q.User) || repo["is-virtual"] != false {
			return nil, errUnsupported
		}
		if q.Op == "limit-set" {
			if ctx.Err() != nil {
				return nil, errWriteFailed
			}
			if result, err := call("set_repo_history_limit", q.Repo, q.Days); err != nil || result != float64(0) {
				return nil, errWriteFailed
			}
		}
		days, err := call("get_repo_history_limit", q.Repo)
		if err != nil && q.Op == "limit-set" {
			return nil, errWriteFailed
		}
		return days, err
	case "clean":
		if q.Days < 0 || !admin() {
			return nil, errUnsupported
		}
		users, err := relatedUsers(q.Repo, owner)
		if err != nil {
			return nil, errUnsupported
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		if _, err := call("clean_up_repo_history", q.Repo, q.Days); err != nil {
			return nil, errWriteFailed
		}
		return map[string]any{"name": repo["name"], "users": users}, nil
	case "revert":
		commit, err := call("seafile_get_commit", q.Repo, 1, q.Commit)
		if err != nil || commit == nil || (!staff && owner != q.User) || (repo["encrypted"] != false && !decrypted(q.Repo, q.User)) {
			return nil, errUnsupported
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		if _, err := call("seafile_revert_on_server", q.Repo, q.Commit, q.User); err != nil {
			return nil, errWriteFailed
		}
		return true, nil
	case "transfer":
		return webTransfer(ctx, q, repo, owner)
	}

	folder := "/"
	switch q.Op {
	case "dirent", "trash", "offset":
		folder = q.Path
	case "restore-file", "restore-dir":
		folder = path.Dir(q.Path)
	}
	perm, err := folderPerm(q.Repo, folder, q.User)
	if err != nil {
		return nil, errUnsupported
	}
	switch q.Op {
	case "view":
		quota, err := call("check_quota", q.Repo, 0)
		left, ok := quota.(float64)
		if err != nil || !ok {
			return nil, errUnsupported
		}
		shared, err := call("repo_has_been_shared", q.Repo, 1)
		if err != nil {
			return nil, errUnsupported
		}
		public, err := call("is_inner_pub_repo", q.Repo)
		if err != nil {
			return nil, errUnsupported
		}
		return map[string]any{"repo": repo, "perm": perm, "owner": owner, "department": department, "admin": admin(), "no_quota": left < 0,
			"shared": shared != float64(0) || public != float64(0),
			"locked": repo["encrypted"] != false && !decrypted(q.Repo, q.User)}, nil
	case "root": // Of the library, and optionally the presence of a file.
		if q.Path != "/" && !objectID("seafile_get_file_id_by_path", q.Repo, q.Path) {
			return nil, errUnsupported
		}
		return map[string]any{"perm": perm, "virtual": repo["is-virtual"]}, nil
	case "dirent":
		d := dirent(q.Repo, q.Path)
		if q.Path == "/" || d == nil || !objectID("seafile_get_dir_id_by_path", q.Repo, q.Path) {
			return nil, errUnsupported
		}
		return map[string]any{"perm": perm, "name": d["obj-name"], "mtime": d["mtime"]}, nil
	case "dirents":
		out := make([]map[string]any, len(q.Paths))
		for i, p := range q.Paths {
			if !cleanPath(p) || p == "/" || ctx.Err() != nil {
				return nil, errUnsupported
			}
			raw, err := call("seafile_get_dirent_by_path", repo["store-id"], p)
			if err != nil {
				return nil, errUnsupported
			}
			out[i], _ = raw.(map[string]any)
		}
		return out, nil
	case "users":
		return relatedUsers(q.Repo, owner)
	case "offset": // Seahub asks nobody for a permission here.
		if !objectID("seafile_get_dir_id_by_path", q.Repo, q.Path) || len(q.Paths) != 1 || strings.Contains(q.Paths[0], "/") ||
			!cleanPath(path.Join(q.Path, q.Paths[0])) {
			return nil, errUnsupported
		}
		return call("seafile_get_upload_tmp_file_offset", q.Repo, path.Join(q.Path, q.Paths[0]), q.Time)
	case "password":
		if repo["encrypted"] != true || q.Password == "" {
			return nil, errUnsupported
		}
		// A wrong password changes nothing, and Seahub words the refusal.
		if _, err := call("seafile_set_passwd", q.Repo, q.User, q.Password); err != nil {
			return nil, errUnsupported
		}
		return true, nil
	case "keep":
		return call("get_repo_history_limit", q.Repo)
	case "trash":
		if !objectID("seafile_get_dir_id_by_path", q.Repo, q.Path) || q.Days < 0 {
			return nil, errUnsupported
		}
		raw, err := call("get_deleted", q.Repo, q.Days, q.Path, q.Scan, 100)
		if err != nil {
			return nil, errUnsupported
		}
		return pick(raw, "commit-id", "obj-id", "obj-name", "basedir", "mode", "delete-time", "file-size", "scan-stat")
	case "history":
		if v := repo["enc-version"]; repo["encrypted"] != false && (v == float64(1) || v == float64(2)) && !decrypted(q.Repo, q.User) {
			return nil, errUnsupported
		}
		raw, err := call("seafile_get_commit_list", q.Repo, q.Start, q.Count)
		if err != nil {
			return nil, errUnsupported
		}
		return pick(raw, "id", "creator-name", "ctime", "desc", "client-version", "device-name", "second-parent-id", "new-merge", "conflict")
	case "commit-dir":
		commit, err := call("seafile_get_commit", q.Repo, 1, q.Commit)
		if err != nil || commit == nil {
			return nil, errUnsupported
		}
		dir, err := call("seafile_get_dir_id_by_commit_and_path", q.Repo, q.Commit, q.Path)
		if id, _ := dir.(string); err != nil || id == "" {
			return nil, errUnsupported
		}
		raw, err := call("seafile_list_dir", q.Repo, dir, -1, -1)
		if err != nil {
			return nil, errUnsupported
		}
		return pick(raw, "mode", "size", "obj-id", "obj-name")
	case "restore-file", "restore-dir":
		kind, err := oldKind(q.Repo, q.Commit, q.Path)
		if err != nil || "restore-"+kind != q.Op || perm != "rw" || q.Path == "/" {
			return nil, errUnsupported
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		if _, err := call("seafile_revert_"+kind, q.Repo, q.Commit, q.Path, q.User); err != nil {
			return nil, errWriteFailed
		}
		return true, nil
	case "restore-all":
		return webRestoreAll(ctx, q, perm)
	}
	return nil, errUnsupported
}

// decrypted reports whether the user has unlocked an encrypted library in the web app.
func decrypted(repo, user string) bool {
	set, err := rpcclient.Call("seafile_is_passwd_set", repo, user)
	return err == nil && set != float64(0)
}

// oldKind tells what a path was in a commit: dir, file or nothing.
func oldKind(repo, commit, p string) (string, error) {
	for _, kind := range []string{"dir", "file"} {
		id, err := rpcclient.Call("seafile_get_"+kind+"_id_by_commit_and_path", repo, commit, p)
		if err != nil {
			return "", errUnsupported
		}
		if s, _ := id.(string); s != "" {
			return kind, nil
		}
	}
	return "", nil
}

type restored struct {
	Path  string `json:"path"`
	IsDir *bool  `json:"is_dir,omitempty"`
	Error string `json:"error_msg,omitempty"`
}

// webRestoreAll mirrors RepoTrashRevertDirents: one failed entry does not stop the others.
func webRestoreAll(ctx context.Context, q libraryRequest, perm string) (any, error) {
	if perm != "rw" || len(q.Paths) == 0 || len(q.Paths) > 1000 || q.Commit == "" {
		return nil, errUnsupported
	}
	kinds := make([]string, len(q.Paths))
	for i, p := range q.Paths {
		if !cleanPath(p) || p == "/" || ctx.Err() != nil {
			return nil, errUnsupported
		}
		var err error
		if kinds[i], err = oldKind(q.Repo, q.Commit, p); err != nil {
			return nil, errUnsupported
		}
	}
	done, failed := []restored{}, []restored{}
	for i, p := range q.Paths {
		if kinds[i] == "" {
			failed = append(failed, restored{Path: p, Error: "Dirent " + p + " not found."})
			continue
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		if _, err := rpcclient.Call("seafile_revert_"+kinds[i], q.Repo, q.Commit, p, q.User); err != nil {
			message, refused := strings.CutPrefix(err.Error(), "searpc server returned error : ")
			if !refused { // The outcome is unknown.
				return nil, errWriteFailed
			}
			failed = append(failed, restored{Path: p, Error: message})
			continue
		}
		dir := kinds[i] == "dir"
		done = append(done, restored{Path: p, IsDir: &dir})
	}
	return map[string]any{"failed": failed, "success": done}, nil
}

// webTransfer starts a move or copy that reports its progress: the async batch
// views, or with Kind the single dirent of copy-move-task.
func webTransfer(ctx context.Context, q libraryRequest, src map[string]any, owner string) (any, error) {
	call := rpcclient.Call
	move, same := q.Task == "move", q.Repo == q.DstRepo
	if len(q.DstRepo) != 36 || !utils.IsValidUUID(q.DstRepo) || !cleanPath(q.Dst) || !cleanNames(q.Paths) || len(q.Paths) > 1000 ||
		(same && (q.Kind == "" || (move && q.Path == q.Dst) || inside(q.Dst, q.Path, q.Paths))) {
		return nil, errUnsupported
	}
	raw, err := call("seafile_get_repo", q.DstRepo)
	dst, ok := raw.(map[string]any)
	if err != nil || !ok || dst["id"] != q.DstRepo {
		return nil, errUnsupported
	}
	for _, r := range []map[string]any{src, dst} {
		// Seahub asks for the password of an encrypted library.
		if r["is-virtual"] != false || r["is-corrupted"] != false || r["version"] != float64(1) || r["encrypted"] != false {
			return nil, errUnsupported
		}
	}
	dir, err := call("seafile_get_dir_id_by_path", q.Repo, q.Path)
	if err != nil || dir == nil || !objectID("seafile_get_dir_id_by_path", q.DstRepo, q.Dst) {
		return nil, errUnsupported
	}
	perm, err := folderPerm(q.Repo, q.Path, q.User)
	if err != nil || (move && perm != "rw") || requireRW(q.DstRepo, q.User, q.Dst) != nil {
		return nil, errUnsupported
	}
	taken, err := direntNames(q.DstRepo, q.Dst)
	if err != nil {
		return nil, errUnsupported
	}
	entries := map[string]map[string]any{}
	for offset := 0; ; offset += 1000 {
		raw, err := call("seafile_list_dir", q.Repo, dir, offset, 1000)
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
	var size float64
	names := make([]string, len(q.Paths))
	for i, n := range q.Paths {
		d := entries[n]
		mode, ok := d["mode"].(float64)
		if !ok || ctx.Err() != nil {
			return nil, errUnsupported
		}
		isDir := int(mode)&0170000 == 0040000
		if q.Kind != "" && isDir != (q.Kind == "dir") {
			return nil, errUnsupported
		}
		if isDir {
			if perm, err := folderPerm(q.Repo, path.Join(q.Path, n), q.User); err != nil || (move && perm != "rw") {
				return nil, errUnsupported
			}
		} else if size, ok = d["size"].(float64); !ok || size < 0 {
			return nil, errUnsupported
		}
		if names[i] = freeName(taken, n); len(names[i]) > 255 {
			return nil, errUnsupported
		}
	}
	// Seahub leaves the quota of the batch views to the RPC, which fails the task.
	if q.Kind != "" {
		other, err := call("seafile_get_repo_owner", q.DstRepo)
		if err != nil {
			return nil, errUnsupported
		}
		if !move || other != owner {
			if quota, err := call("check_quota", q.DstRepo, int64(size)); err != nil || quota != float64(0) {
				return nil, errUnsupported
			}
		}
	}
	from, _ := json.Marshal(q.Paths)
	to, _ := json.Marshal(names)
	method, args := "seafile_copy_file", []any{q.Repo, q.Path, string(from), q.DstRepo, q.Dst, string(to)}
	if move {
		method, args = "seafile_move_file", append(args, 0) // replace
	}
	if ctx.Err() != nil {
		return nil, errWriteFailed
	}
	raw, err = call(method, append(args, q.User, 1, 0)...)
	result, ok := raw.(map[string]any)
	if err != nil || !ok {
		return nil, errWriteFailed
	}
	id, _ := result["task-id"].(string)
	return map[string]any{"background": result["background"] == true, "task": id}, nil
}
