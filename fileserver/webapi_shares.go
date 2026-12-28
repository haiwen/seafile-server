package main

import (
	"context"
	"encoding/json"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/haiwen/seafile-server/fileserver/utils"
	"golang.org/x/text/unicode/norm"
)

// Sharing libraries and folders with users and groups for webapi. A write is
// sent twice: without Apply it only checks and describes the targets, so that
// webapi can still leave the request to Seahub, and with Apply it checks again
// and changes the shares.
type shareRequest struct {
	User        string
	Repo        string
	Path        string
	Op          string // list, info, out, add, update, remove, leave
	Apply       bool
	Users       []string
	Groups      []int
	Permission  string
	From        string          // leave: who shared the library
	Roles       map[string]bool // Seahub's can_share_repo for each role
	OwnerOnly   bool
	AllGroups   bool // ENABLE_SHARE_TO_ALL_GROUPS
	Departments bool // ENABLE_SHARE_TO_DEPARTMENT
	// Rows of Seahub's extra permission tables for this library.
	Admin       bool  // the caller is a library admin
	AdminGroups []int // the staff of these groups are library admins
	AdminTarget bool  // the target of a removal is a library admin
}

type shareTarget struct {
	User    string   `json:"user,omitempty"`
	Group   int      `json:"group,omitempty"`
	Name    string   `json:"name,omitempty"`    // of the group
	Perm    string   `json:"perm,omitempty"`    // of the existing share
	Refused string   `json:"refused,omitempty"` // missing, denied, shared or error
	Members []string `json:"members,omitempty"`
}

func serveWebShares(w http.ResponseWriter, r *http.Request) {
	var q shareRequest
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q) != nil ||
		q.User == "" || strings.ContainsRune(q.User+q.Path+q.From+strings.Join(q.Users, ""), 0) ||
		(q.Op != "out" && (!utils.IsValidUUID(q.Repo) || strings.ToLower(q.Repo) != q.Repo ||
			!strings.HasPrefix(q.Path, "/") || path.Clean(q.Path) != q.Path || !norm.NFC.IsNormalString(q.Path))) {
		w.WriteHeader(503)
		return
	}
	out, err := webShares(r.Context(), q)
	replyWebWrite(w, out, err)
}

func webShares(ctx context.Context, q shareRequest) (any, error) {
	call := rpcclient.Call
	raw, err := call("get_emailuser", q.User)
	account, ok := raw.(map[string]any)
	if err != nil || !ok || account["is-active"] != true || account["email"] != q.User {
		return nil, errUnsupported
	}
	if q.Op == "out" {
		return webSharedOut(q.User)
	}
	raw, err = call("seafile_get_repo", q.Repo)
	repo, ok := raw.(map[string]any)
	if err != nil || !ok || repo["id"] != q.Repo {
		return nil, errUnsupported
	}
	if q.Op == "leave" {
		return webLeaveShare(ctx, q, repo)
	}
	raw, err = call("seafile_get_repo_owner", q.Repo)
	owner, _ := raw.(string)
	// A shared folder has its own library.
	if err != nil || owner == "" || repo["is-virtual"] != false ||
		repo["is-corrupted"] != false || (repo["encrypted"] != false && q.Path != "/") {
		return nil, errUnsupported
	}
	department, staff, err := departmentOwner(owner, q.User)
	if err != nil {
		return nil, err
	}
	if department != "" {
		// Never treat the ownership row as a share to add, modify or remove.
		if q.Op == "info" || slices.ContainsFunc(q.Groups, func(id int) bool { return strconv.Itoa(id)+"@seafile_group" == owner }) {
			return nil, errUnsupported
		}
	}
	if q.Op != "list" && owner != q.User && (q.OwnerOnly || (!staff && !sharedAdmin(q))) {
		return nil, errUnsupported
	}
	if q.Op == "info" { // Seahub asks only for a library admin here.
		names := map[int]string{}
		for _, id := range q.Groups {
			if names[id], _, err = groupInfo(id); err != nil {
				return nil, err
			}
		}
		return map[string]any{"name": repo["repo-name"], "groups": names}, nil
	}
	perm, err := call("check_permission", q.Repo, q.User)
	if err != nil || (perm != "r" && perm != "rw") || !objectID("seafile_get_dir_id_by_path", q.Repo, q.Path) {
		return nil, errUnsupported
	}
	if q.Op == "list" {
		users, groups, err := shareItems(q.Repo, q.Path, owner)
		if department != "" {
			groups = slices.DeleteFunc(groups, func(t shareTarget) bool { return strconv.Itoa(t.Group)+"@seafile_group" == owner })
		}
		return map[string]any{"users": users, "groups": groups}, err
	}
	role, _ := account["role"].(string)
	allowed, known := q.Roles[role]
	if !known {
		allowed = q.Roles["default"]
	}
	if !allowed || (q.Op != "remove" && !slices.Contains([]string{"r", "rw", "admin"}, q.Permission)) ||
		(q.Op == "add" && q.Path != "/" && repo["status"] != float64(0)) {
		return nil, errUnsupported
	}
	targets, err := shareTargets(q, owner)
	if err != nil || !q.Apply {
		return targets, err
	}
	for i := range targets {
		if targets[i].Refused != "" {
			continue
		}
		if ctx.Err() != nil {
			return nil, errWriteFailed
		}
		if changeShare(q, owner, targets[i]) != nil {
			if q.Op != "add" {
				return nil, errWriteFailed
			}
			targets[i].Refused = "error"
			continue
		}
		auditShare(q, targets[i])
	}
	// Without this a sync client keeps a withdrawn permission for up to two hours.
	permCache.Clear()
	return targets, nil
}

// shareItems lists the shares of a folder. Seahub removes the shares of
// deleted groups while listing, so those stay there.
func shareItems(repo, p, owner string) (users, groups []shareTarget, err error) {
	call := rpcclient.Call
	var rawUsers, rawGroups any
	var errGroups error
	if p == "/" {
		rawUsers, err = call("seafile_list_repo_shared_to", owner, repo)
		rawGroups, errGroups = call("seafile_list_repo_shared_group", owner, repo)
	} else {
		rawUsers, err = call("seafile_get_shared_users_for_subdir", repo, p, owner)
		rawGroups, errGroups = call("seafile_get_shared_groups_for_subdir", repo, p, owner)
	}
	if err != nil || errGroups != nil {
		return nil, nil, errUnsupported
	}
	users, groups = []shareTarget{}, []shareTarget{}
	items, _ := rawUsers.([]any)
	for _, item := range items {
		d, _ := item.(map[string]any)
		user, _ := d["user"].(string)
		perm, _ := d["perm"].(string)
		if user == "" || perm == "" {
			return nil, nil, errUnsupported
		}
		users = append(users, shareTarget{User: user, Perm: perm})
	}
	items, _ = rawGroups.([]any)
	for _, item := range items {
		d, _ := item.(map[string]any)
		id, _ := d["group-id"].(float64)
		perm, _ := d["perm"].(string)
		name, _, err := groupInfo(int(id))
		if err != nil || name == "" || perm == "" {
			return nil, nil, errUnsupported
		}
		groups = append(groups, shareTarget{Group: int(id), Name: name, Perm: perm})
	}
	return users, groups, nil
}

// groupInfo returns an empty name for a missing group.
func groupInfo(id int) (name string, department bool, err error) {
	raw, err := rpcclient.Call("get_group", id)
	if err != nil {
		return "", false, errUnsupported
	}
	if raw == nil {
		return "", false, nil
	}
	group, _ := raw.(map[string]any)
	name, _ = group["group-name"].(string)
	parent, ok := group["parent-group-id"].(float64)
	if name == "" || !ok {
		return "", false, errUnsupported
	}
	return name, parent != 0, nil
}

// sharedAdmin mirrors is_repo_admin. An admin row can outlive its share, so the share must still exist.
func sharedAdmin(q shareRequest) bool {
	call := rpcclient.Call
	if q.Admin {
		if share, err := call("get_shared_repo_by_path", q.Repo, nil, q.User, 0); err == nil && share != nil {
			return true
		}
	}
	return slices.ContainsFunc(q.AdminGroups, func(id int) bool {
		staff, err := call("check_group_staff", id, q.User, 0)
		if err != nil || staff != float64(1) {
			return false
		}
		share, err := call("get_group_shared_repo_by_path", q.Repo, nil, id, 0)
		return err == nil && share != nil
	})
}

// shareTargets decides about every target like DirSharedItemsEndpoint, in the
// caller's order. Refused targets are answers of Seahub to an addition.
func shareTargets(q shareRequest, owner string) ([]shareTarget, error) {
	call := rpcclient.Call
	users, groups, err := shareItems(q.Repo, q.Path, owner)
	if err != nil {
		return nil, err
	}
	out := []shareTarget{}
	for i, user := range q.Users {
		// A repeated target depends on the outcome of its first appearance, and
		// Seahub rejects the owner halfway through the list.
		if user == owner || slices.Contains(q.Users[:i], user) {
			return nil, errUnsupported
		}
		raw, err := call("get_emailuser", user)
		if err != nil {
			return nil, errUnsupported
		}
		account, _ := raw.(map[string]any)
		t := shareTarget{User: user}
		found := slices.IndexFunc(users, func(s shareTarget) bool { return s.User == user })
		if q.Op != "add" {
			if found < 0 || (q.Op == "update" && account["email"] != user) {
				return nil, errUnsupported
			}
			t.Perm = users[found].Perm
		} else if raw == nil {
			t.Refused = "missing"
		} else if account["email"] != user {
			return nil, errUnsupported
		} else if found >= 0 {
			t.Refused = "shared"
		}
		out = append(out, t)
	}
	for i, id := range q.Groups {
		if id <= 0 || slices.Contains(q.Groups[:i], id) {
			return nil, errUnsupported
		}
		name, department, err := groupInfo(id)
		if err != nil {
			return nil, err
		}
		t := shareTarget{Group: id, Name: name}
		found := slices.IndexFunc(groups, func(s shareTarget) bool { return s.Group == id })
		if q.Op != "add" {
			if found < 0 {
				return nil, errUnsupported
			}
			t.Perm = groups[found].Perm
			out = append(out, t)
			continue
		}
		if name == "" {
			t.Refused = "missing"
			out = append(out, t)
			continue
		}
		inStructure := 0
		if department {
			inStructure = 1
		}
		member, err := call("is_group_user", id, q.User, inStructure)
		if err != nil {
			return nil, errUnsupported
		}
		staff, err := call("check_group_staff", id, q.User, 0)
		if err != nil {
			return nil, errUnsupported
		}
		if (!q.AllGroups && member != float64(1)) || (department && !(q.Departments && staff == float64(1))) {
			t.Refused = "denied"
		} else if found >= 0 {
			t.Refused = "shared"
		} else {
			if org, err := call("get_org_id_by_group", id); err != nil || org == nil || org.(float64) > 0 {
				return nil, errUnsupported
			}
			raw, err := call("get_group_members", id, -1, -1)
			if err != nil {
				return nil, errUnsupported
			}
			members, _ := raw.([]any)
			for _, item := range members {
				m, _ := item.(map[string]any)
				user, _ := m["user-name"].(string)
				if user == "" {
					return nil, errUnsupported
				}
				if user != q.User {
					t.Members = append(t.Members, user)
				}
			}
		}
		out = append(out, t)
	}
	return out, nil
}

// changeShare makes the one RPC of share_dir_to_user and its siblings.
func changeShare(q shareRequest, owner string, t shareTarget) error {
	perm := q.Permission
	if perm == "admin" {
		perm = "rw" // Seahub keeps the rest in its own table.
	}
	root := q.Path == "/"
	var method string
	var args []any
	switch {
	case q.Op == "add" && t.User != "" && root:
		method, args = "seafile_add_share", []any{q.Repo, owner, t.User, perm}
	case q.Op == "add" && t.User != "":
		method, args = "share_subdir_to_user", []any{q.Repo, q.Path, owner, t.User, perm, ""}
	case q.Op == "add" && root:
		method, args = "seafile_group_share_repo", []any{q.Repo, t.Group, owner, perm}
	case q.Op == "add":
		method, args = "share_subdir_to_group", []any{q.Repo, q.Path, owner, t.Group, perm, ""}
	case q.Op == "update" && t.User != "" && root:
		method, args = "set_share_permission", []any{q.Repo, owner, t.User, perm}
	case q.Op == "update" && t.User != "":
		method, args = "update_share_subdir_perm_for_user", []any{q.Repo, q.Path, owner, t.User, perm}
	case q.Op == "update" && root:
		method, args = "set_group_repo_permission", []any{t.Group, q.Repo, perm}
	case q.Op == "update":
		method, args = "update_share_subdir_perm_for_group", []any{q.Repo, q.Path, owner, t.Group, perm}
	case q.Op == "remove" && t.User != "" && root:
		method, args = "seafile_remove_share", []any{q.Repo, owner, t.User}
	case q.Op == "remove" && t.User != "":
		method, args = "unshare_subdir_for_user", []any{q.Repo, q.Path, owner, t.User}
	case q.Op == "remove" && root:
		method, args = "seafile_group_unshare_repo", []any{q.Repo, t.Group, q.User}
	case q.Op == "remove":
		method, args = "unshare_subdir_for_group", []any{q.Repo, q.Path, owner, t.Group}
	default:
		return errUnsupported
	}
	// Seahub overlooks a plain -1, which reports a failed database write.
	if result, err := rpcclient.Call(method, args...); err != nil || result == nil || result == float64(-1) {
		return errWriteFailed
	}
	return nil
}

// auditShare mirrors send_perm_audit_msg, which ignores failures.
func auditShare(q shareRequest, t shareTarget) {
	etype := map[string]string{"add": "add-repo-perm", "update": "modify-repo-perm", "remove": "delete-repo-perm"}[q.Op]
	perm, to := q.Permission, any(t.User)
	if q.Op == "remove" {
		if perm = t.Perm; q.AdminTarget {
			perm = "admin"
		}
	}
	if t.User == "" {
		to = t.Group
	}
	event, _ := json.Marshal(map[string]any{"msg_type": "perm-change", "etype": etype, "from_user": q.User, "to": to,
		"repo_id": q.Repo, "file_path": q.Path, "perm": perm})
	_, _ = rpcclient.Call("publish_event", "seahub.audit", string(event))
}

// webLeaveShare mirrors the personal case of BeSharedRepo.delete: the caller
// drops a share, of a library or of a folder's virtual library.
func webLeaveShare(ctx context.Context, q shareRequest, repo map[string]any) (any, error) {
	raw, err := rpcclient.Call("get_shared_repo_by_path", q.Repo, nil, q.User, 0)
	share, _ := raw.(map[string]any)
	perm, _ := share["permission"].(string)
	if err != nil || perm == "" || q.From == "" || share["user"] != q.From {
		return nil, errUnsupported
	}
	if !q.Apply {
		return true, nil
	}
	if ctx.Err() != nil {
		return nil, errWriteFailed
	}
	if result, err := rpcclient.Call("seafile_remove_share", q.Repo, q.From, q.User); err != nil || result != float64(0) {
		return nil, errWriteFailed
	}
	permCache.Clear()
	audit := shareRequest{User: q.User, Repo: q.Repo, Path: "/", Op: "remove", AdminTarget: q.AdminTarget}
	if repo["is-virtual"] == true {
		audit.Repo, _ = repo["origin-repo-id"].(string)
		audit.Path, _ = repo["origin-path"].(string)
	}
	auditShare(audit, shareTarget{User: q.User, Perm: perm})
	return true, nil
}

// webSharedOut lists what the caller shares: users, then groups, then public libraries.
func webSharedOut(user string) (any, error) {
	call := rpcclient.Call
	out, names := []map[string]any{}, map[int]string{}
	for _, list := range [][]any{{"seafile_list_share_repos", user, "from_email", -1, -1},
		{"get_group_repos_by_owner", user}, {"list_inner_pub_repos_by_owner", user}} {
		raw, err := call(list[0].(string), list[1:]...)
		if err != nil {
			return nil, errUnsupported
		}
		repos, _ := raw.([]any)
		for _, item := range repos {
			repo, _ := item.(map[string]any)
			entry := map[string]any{}
			for _, k := range []string{"repo-id", "repo-name", "name", "encrypted", "share-type", "permission", "last-modifier",
				"user", "group-id", "is-virtual", "origin-repo-id", "origin-repo-name", "origin-path"} {
				entry[k] = repo[k]
			}
			if repo["share-type"] == "group" {
				id, _ := repo["group-id"].(float64)
				name, seen := names[int(id)]
				if !seen {
					if name, _, err = groupInfo(int(id)); err != nil {
						return nil, err
					}
					names[int(id)] = name
				}
				entry["group-name"] = name
			}
			out = append(out, entry)
		}
	}
	return out, nil
}
