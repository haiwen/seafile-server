package main

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Groups, user lookup, devices and logout for webapi. Every answer is for an
// active caller, and every check precedes the first change. Seahub keeps
// organization groups and requests that require the Pro quota API.
type groupRequest struct {
	User   string
	Op     string
	Group  int
	Name   string // create, rename, search
	Email  string
	Emails []string
	Device string
	Admin  bool
	Single bool
	Repos  bool
	Start  int
	Limit  int
	Roles  map[string]bool // Seahub's permission for this operation by role
	// Set by webapi_admin.go, which checked the caller: User only names the owner.
	forAdmin bool
}

type groupMember struct {
	User   string `json:"user"`
	Admin  bool   `json:"admin"`
	Owner  bool   `json:"owner"`
	Failed string `json:"failed,omitempty"` // missing, member or error
}

func serveWebGroups(w http.ResponseWriter, r *http.Request) {
	var q groupRequest
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q) != nil ||
		q.User == "" || strings.ContainsRune(q.User+q.Name+q.Email+q.Device+strings.Join(q.Emails, ""), 0) {
		w.WriteHeader(503)
		return
	}
	out, err := webGroups(r.Context(), q)
	replyWebWrite(w, out, err)
}

// roleAllowed mirrors get_enabled_role_permissions_by_role: an unknown role counts as the default one.
func roleAllowed(roles map[string]bool, role any) bool {
	name, _ := role.(string)
	allowed, known := roles[name]
	if !known {
		allowed = roles["default"]
	}
	return allowed
}

func rpcList(method string, args ...any) ([]map[string]any, error) {
	raw, err := rpcclient.Call(method, args...)
	items, ok := raw.([]any)
	if err != nil || (!ok && raw != nil) {
		return nil, errUnsupported
	}
	out := make([]map[string]any, len(items))
	for i, item := range items {
		if out[i], ok = item.(map[string]any); !ok {
			return nil, errUnsupported
		}
	}
	return out, nil
}

func rpcTrue(method string, args ...any) (bool, error) {
	raw, err := rpcclient.Call(method, args...)
	n, ok := raw.(float64)
	if err != nil || !ok {
		return false, errUnsupported
	}
	return n == 1, nil
}

// plainGroup returns a group that is neither a department nor owned by an organization.
func plainGroup(id int) (map[string]any, error) {
	return localGroup(id, false)
}

func localGroup(id int, allowDepartment bool) (map[string]any, error) {
	raw, err := rpcclient.Call("get_group", id)
	group, ok := raw.(map[string]any)
	parent, valid := group["parent-group-id"].(float64)
	if err != nil || !ok || id <= 0 || !valid || (!allowDepartment && parent != 0) {
		return nil, errUnsupported
	}
	org, err := rpcclient.Call("get_org_id_by_group", id)
	if n, ok := org.(float64); err != nil || !ok || n > 0 {
		return nil, errUnsupported
	}
	return group, nil
}

// A department administrator must be direct staff of this exact group.
// A child group's members inherit access to its ancestors, not staff rights.
func departmentOwner(owner, user string) (string, bool, error) {
	if !strings.Contains(owner, "@seafile_group") {
		return "", false, nil
	}
	id, err := strconv.Atoi(strings.TrimSuffix(owner, "@seafile_group"))
	if err != nil || owner != strconv.Itoa(id)+"@seafile_group" {
		return "", false, errUnsupported
	}
	g, err := localGroup(id, true)
	name, _ := g["group-name"].(string)
	if err != nil || name == "" || g["parent-group-id"] == float64(0) {
		return "", false, errUnsupported
	}
	if user == "" {
		return name, false, nil
	}
	staff, err := rpcTrue("check_group_staff", id, user, 0)
	return name, staff, err
}

func groupFields(group map[string]any) map[string]any {
	return map[string]any{"id": group["id"], "name": group["group-name"], "owner": group["creator-name"], "timestamp": group["timestamp"]}
}

// groupDetails mirrors get_group_info without the department fields.
func groupDetails(id int, repos bool) (map[string]any, error) {
	group, err := plainGroup(id)
	if err != nil {
		return nil, err
	}
	members, err := rpcList("get_group_members", id, -1, -1)
	if err != nil {
		return nil, err
	}
	admins := []any{}
	for _, m := range members {
		if m["is-staff"] == float64(1) {
			admins = append(admins, m["user-name"])
		}
	}
	out := groupFields(group)
	out["admins"] = admins
	if repos {
		out["repos"], err = groupLibraries(id)
	}
	return out, err
}

func groupLibraries(id int) ([]map[string]any, error) {
	repos, err := rpcList("seafile_get_repos_by_group", id)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, repo := range repos {
		if repo["repo-type"] == "wiki" {
			continue
		}
		raw, err := rpcclient.Call("seafile_get_repo_owner", repo["id"])
		owner, _ := raw.(string)
		modifier, _ := repo["last-modifier"].(string)
		name, _ := repo["name"].(string)
		if err != nil || owner == "" || name == "" || strings.Contains(modifier, "@seafile_group") {
			return nil, errUnsupported
		}
		dept, _, err := departmentOwner(owner, "")
		if err != nil {
			return nil, err
		}
		entry := map[string]any{"owner": owner, "department": dept}
		for _, k := range []string{"id", "name", "size", "last-modified", "last-modifier", "encrypted", "permission"} {
			entry[k] = repo[k]
		}
		out = append(out, entry)
	}
	return out, nil
}

func groupMemberInfo(group map[string]any, id int, user string) (groupMember, error) {
	admin, err := rpcTrue("check_group_staff", id, user, 0)
	return groupMember{User: user, Admin: admin, Owner: group["creator-name"] == user}, err
}

func webGroups(ctx context.Context, q groupRequest) (any, error) {
	call := rpcclient.Call
	raw, err := call("get_emailuser", q.User)
	account, ok := raw.(map[string]any)
	if err != nil || !ok || (account["is-active"] != true && !q.forAdmin) || account["email"] != q.User {
		return nil, errUnsupported
	}
	// change makes one RPC. Until the first one Seahub can still take over.
	started := false
	change := func(method string, args ...any) error {
		if !started && ctx.Err() != nil {
			return errUnsupported
		}
		started = true
		if result, err := call(method, args...); err != nil || result == nil || result == float64(-1) {
			return errWriteFailed
		}
		return nil
	}

	switch q.Op {
	case "logout":
		return webForgetPasswords(q.User)
	case "unlink":
		return true, change("seafile_delete_repo_tokens_by_peer_id", q.User, q.Device)
	case "lookup":
		if !roleAllowed(q.Roles, account["role"]) {
			return nil, errUnsupported
		}
		raw, err := call("get_emailuser", q.Email)
		user, _ := raw.(map[string]any)
		return map[string]any{"email": user["email"], "active": user["is-active"]}, err
	case "search":
		if !roleAllowed(q.Roles, account["role"]) {
			return nil, errUnsupported
		}
		fallthrough
	case "all", "mine":
		method, args := "get_all_groups", []any{-1, -1, nil}
		if q.Op == "mine" {
			method, args = "get_groups", []any{q.User, 1}
		}
		groups, err := rpcList(method, args...)
		if err != nil || (q.Op != "search" && len(groups) > 1000) {
			return nil, errUnsupported
		}
		out := make([]map[string]any, len(groups))
		for i, group := range groups {
			if q.Op == "search" {
				out[i] = groupFields(group)
				continue
			}
			id, _ := group["id"].(float64)
			if ctx.Err() != nil {
				return nil, errUnsupported
			}
			if out[i], err = groupDetails(int(id), q.Repos); err != nil {
				return nil, err
			}
		}
		return out, nil
	case "create":
		if !roleAllowed(q.Roles, account["role"]) || q.Name == "" || groupNameTaken(q.Name) {
			return nil, errUnsupported
		}
		raw, err := call("create_group", q.Name, q.User, nil, 0)
		id, _ := raw.(float64)
		if err != nil || id <= 0 {
			return nil, errWriteFailed
		}
		out, err := groupDetails(int(id), false)
		if err != nil {
			return nil, errWriteFailed
		}
		return out, nil
	}

	allowDepartment := false
	switch q.Op {
	case "members", "member", "search-member", "libraries", "address-members", "check-add", "add", "admin", "remove":
		allowDepartment = true
	}
	group, err := localGroup(q.Group, allowDepartment)
	if err != nil {
		return nil, err
	}
	if q.Op == "address-members" {
		// AddressBookDepartmentMembers lists direct members for any signed-in caller.
		if group["parent-group-id"] == float64(0) {
			return nil, errUnsupported
		}
		found, err := rpcList("get_group_members", q.Group, -1, -1)
		if err != nil || len(found) > 1000 {
			return nil, errUnsupported
		}
		out := []groupMember{}
		for _, m := range found {
			if email, _ := m["user-name"].(string); email != "" {
				out = append(out, groupMember{User: email, Admin: m["is-staff"] == float64(1)})
			}
		}
		return out, nil
	}
	structure := 0
	if group["parent-group-id"] != float64(0) {
		structure = 1
	}
	member, err := rpcTrue("is_group_user", q.Group, q.User, structure)
	if err != nil {
		return nil, err
	}
	me, err := groupMemberInfo(group, q.Group, q.User)
	if err != nil {
		return nil, err
	}
	target := false
	if q.Email != "" {
		if target, err = rpcTrue("is_group_user", q.Group, q.Email, 0); err != nil {
			return nil, err
		}
	}

	switch q.Op {
	case "info":
		if !member {
			return nil, errUnsupported
		}
		return groupDetails(q.Group, false)
	case "libraries":
		if !member {
			return nil, errUnsupported
		}
		return groupLibraries(q.Group)
	case "members", "search-member", "member":
		if q.Op == "member" && !target && structure == 1 {
			target, err = rpcTrue("is_group_user", q.Group, q.Email, 1)
		}
		if err != nil || !member || (q.Op == "member" && !target) {
			return nil, errUnsupported
		}
		found := []map[string]any{{"user-name": q.Email}}
		if q.Op == "members" {
			found, err = rpcList("get_group_members", q.Group, q.Start, q.Limit)
		} else if q.Op == "search-member" {
			found, err = rpcList("search_group_members", q.Group, q.Name)
		}
		if err != nil || len(found) > 1000 {
			return nil, errUnsupported
		}
		out := make([]groupMember, len(found))
		for i, m := range found {
			user, _ := m["user-name"].(string)
			if out[i], err = groupMemberInfo(group, q.Group, user); err != nil || user == "" {
				return nil, errUnsupported
			}
		}
		return out, nil
	case "rename":
		if !(me.Admin || me.Owner) || q.Name == "" || groupNameTaken(q.Name) {
			return nil, errUnsupported
		}
		err = change("set_group_name", q.Group, q.Name)
	case "transfer":
		// Seahub would also hand a group to an account that does not exist.
		if !me.Owner || q.Email == q.User || !userExists(q.Email) {
			return nil, errUnsupported
		}
		staff, errStaff := rpcTrue("check_group_staff", q.Group, q.Email, 0)
		if errStaff != nil {
			return nil, errStaff
		}
		if !target {
			err = change("group_add_member", q.Group, q.User, q.Email)
		}
		if err == nil && !staff {
			err = change("group_set_admin", q.Group, q.Email)
		}
		if err == nil {
			err = change("set_group_creator", q.Group, q.Email)
		}
		if err == nil {
			err = change("group_unset_admin", q.Group, q.User)
		}
	case "delete":
		if !me.Owner {
			return nil, errUnsupported
		}
		if err = change("remove_group", q.Group); err == nil {
			err = change("seafile_remove_repo_group", q.Group, nil)
		}
		permCache.Clear()
		return true, err
	case "add", "check-add":
		if !(me.Admin || me.Owner) {
			return nil, errUnsupported
		}
		// Single additions reject inherited membership. Bulk additions consider only direct membership.
		if structure == 1 && q.Single {
			if len(q.Emails) != 1 {
				return nil, errUnsupported
			}
			if member, err := rpcTrue("is_group_user", q.Group, q.Emails[0], 1); err != nil || member {
				return nil, errUnsupported
			}
		}
		return addGroupMembers(q, group, change)
	case "admin":
		if !me.Owner || !target {
			return nil, errUnsupported
		}
		method := "group_unset_admin"
		if q.Admin {
			method = "group_set_admin"
		}
		if err = change(method, q.Group, q.Email); err != nil {
			return nil, err
		}
		out, err := groupMemberInfo(group, q.Group, q.Email)
		if err != nil {
			return nil, errWriteFailed
		}
		return out, nil
	case "remove":
		if !target {
			return nil, errUnsupported
		}
		if q.Email == q.User {
			err = change("quit_group", q.Group, q.User)
		} else {
			other, errInfo := groupMemberInfo(group, q.Group, q.Email)
			if errInfo != nil || !(me.Owner || (me.Admin && !other.Admin && !other.Owner)) {
				return nil, errUnsupported
			}
			err = change("group_remove_member", q.Group, q.User, q.Email)
		}
		if err == nil {
			err = change("seafile_remove_repo_group", q.Group, q.Email)
		}
		// Without this a sync client keeps the lost access for up to two hours.
		permCache.Clear()
		tokenCache.Clear()
		return true, err
	default:
		return nil, errUnsupported
	}
	if err != nil {
		return nil, err
	}
	out, err := groupDetails(q.Group, false)
	if err != nil {
		return nil, errWriteFailed
	}
	return out, nil
}

// groupNameTaken also reports a failed search, which leaves the answer to Seahub.
func groupNameTaken(name string) bool {
	groups, err := rpcList("search_groups", name, -1, -1)
	return err != nil || slices.ContainsFunc(groups, func(g map[string]any) bool { return g["group-name"] == name })
}

func userExists(email string) bool {
	raw, err := rpcclient.Call("get_emailuser", email)
	user, _ := raw.(map[string]any)
	return err == nil && user["email"] == email
}

// addGroupMembers decides about every address like GroupMembersBulk before it adds the first one.
func addGroupMembers(q groupRequest, group map[string]any, change func(string, ...any) error) (any, error) {
	out := make([]groupMember, len(q.Emails))
	for i, email := range q.Emails {
		raw, err := rpcclient.Call("get_emailuser", email)
		if err != nil || email == "" || slices.Contains(q.Emails[:i], email) {
			return nil, errUnsupported
		}
		out[i] = groupMember{User: email, Owner: group["creator-name"] == email}
		if raw == nil {
			out[i].Failed = "missing"
			continue
		}
		if user, _ := raw.(map[string]any); user["email"] != email {
			return nil, errUnsupported
		}
		if member, err := rpcTrue("is_group_user", q.Group, email, 0); err != nil {
			return nil, err
		} else if member {
			out[i].Failed = "member"
		}
	}
	for i := range out {
		if out[i].Failed != "" || q.Op == "check-add" {
			continue
		}
		if err := change("group_add_member", q.Group, q.User, out[i].User); err == errUnsupported {
			return nil, err
		} else if err != nil {
			out[i].Failed = "error"
		}
	}
	return out, nil
}

// webForgetPasswords mirrors User.remove_repo_passwds.
func webForgetPasswords(user string) (any, error) {
	seen := map[string]bool{}
	for _, list := range [][]any{{"seafile_list_owned_repos", user, 0, -1, -1}, {"seafile_list_share_repos", user, "to_email", -1, -1},
		{"get_group_repos_by_user", user}, {"list_inner_pub_repos"}} {
		repos, err := rpcList(list[0].(string), list[1:]...)
		if err != nil {
			return nil, err
		}
		for _, repo := range repos {
			id, _ := repo["id"].(string)
			if repo["encrypted"] == false || id == "" || seen[id] {
				continue
			}
			if seen[id], err = rpcTrue("seafile_is_passwd_set", id, user); err != nil {
				return nil, err
			}
		}
	}
	for id, set := range seen {
		if set {
			// Seahub logs out even if this fails.
			_, _ = rpcclient.Call("seafile_unset_passwd", id, user)
		}
	}
	return true, nil
}
