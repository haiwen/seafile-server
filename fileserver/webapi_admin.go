package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/haiwen/seafile-server/fileserver/utils"
)

// The system admin panel for webapi. Every operation passes webStaff first:
// the caller must be active staff now, whatever the session or token says.
// Which admin role may do what is Seahub's table and is checked in admin.ts.
// As elsewhere, checks precede the first change and errWriteFailed is final.
type adminRequest struct {
	User     string
	Op       string
	Email    string // the account an operation is about
	Emails   []string
	Group    int
	Repo     string
	Items    []webItem
	Name     string
	Owner    string
	Password string
	Device   string
	OrderBy  string
	Status   *int
	Staff    *bool
	Active   *bool
	Quota    *int64
	Admin    bool
	Start    int
	Limit    int
}

// More accounts or libraries than this and Seahub does the work.
const adminBatch = 1000

var virtualID = regexp.MustCompile(`^[0-9a-f]{32}@auth\.local$`)

func serveWebAdmin(w http.ResponseWriter, r *http.Request) {
	var q adminRequest
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q) != nil || !q.clean() {
		w.WriteHeader(503)
		return
	}
	if err := webStaff(q.User); err != nil {
		w.WriteHeader(503)
		return
	}
	out, err := webAdminRead(q)
	if err == errNotRead {
		out, err = webAdminWrite(r.Context(), q)
	}
	replyWebWrite(w, out, err)
}

func (q adminRequest) clean() bool {
	text := q.User + q.Email + strings.Join(q.Emails, "") + q.Name + q.Owner + q.Password + q.Device
	return q.User != "" && !strings.ContainsRune(text, 0) && len(q.Emails) <= adminBatch && len(q.Items) <= adminBatch &&
		(q.Repo == "" || (utils.IsValidUUID(q.Repo) && strings.ToLower(q.Repo) == q.Repo)) &&
		q.Start >= 0 && slices.Contains([]string{"", "size", "file_count"}, q.OrderBy)
}

// webStaff confirms the one thing every admin operation needs.
func webStaff(user string) error {
	raw, err := rpcclient.Call("get_emailuser", user)
	account, _ := raw.(map[string]any)
	if err != nil {
		return errUnsupported
	}
	return staffAccount(account, user)
}

func staffAccount(account map[string]any, user string) error {
	if user == "" || account["email"] != user || account["is-active"] != true || account["is-staff"] != true {
		return errUnsupported
	}
	return nil
}

// adminTarget returns an existing account of the local database outside organizations.
func adminTarget(email string) (map[string]any, error) {
	raw, err := rpcclient.Call("get_emailuser", email)
	account, _ := raw.(map[string]any)
	if err != nil || email == "" || account["email"] != email || account["source"] != "DB" {
		return nil, errUnsupported
	}
	if orgs, err := rpcList("get_orgs_by_user", email); err != nil || len(orgs) > 0 {
		return nil, errUnsupported
	}
	return account, nil
}

// departmentName is group_id_to_name for the owner of a department library.
func departmentName(owner string) (any, error) {
	id, _, found := strings.Cut(owner, "@seafile_group")
	if !found {
		return nil, nil
	}
	n, err := strconv.Atoi(id)
	if err != nil {
		return nil, errUnsupported
	}
	raw, err := rpcclient.Call("get_group", n)
	if err != nil {
		return nil, errUnsupported
	}
	group, _ := raw.(map[string]any)
	name, _ := group["group-name"].(string)
	return name, nil
}

// adminRepos describes libraries like get_repo_info, without virtual ones and the template library.
func adminRepos(repos []map[string]any) ([]map[string]any, error) {
	system, err := rpcclient.Call("get_system_default_repo_id")
	if err != nil {
		return nil, errUnsupported
	}
	out := []map[string]any{}
	for _, repo := range repos {
		if repo["is-virtual"] == true || repo["repo-id"] == system {
			continue
		}
		raw, err := rpcclient.Call("seafile_get_repo_owner", repo["repo-id"])
		if err != nil {
			return nil, errUnsupported
		}
		owner, _ := raw.(string)
		group, err := departmentName(owner)
		if err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"id": repo["repo-id"], "name": repo["repo-name"], "owner": owner, "group": group,
			"size": repo["size"], "encrypted": repo["encrypted"], "file_count": repo["file-count"], "status": repo["status"],
			"last_modified": repo["last-modified"]})
	}
	return out, nil
}

func firstPage(items []map[string]any, limit int) ([]map[string]any, bool) {
	if len(items) > limit {
		return items[:limit], true
	}
	return items, false
}

var errNotRead = errors.New("not a read")

func webAdminRead(q adminRequest) (any, error) {
	call := rpcclient.Call
	emails := func(users []map[string]any, err error) (any, error) {
		out := []any{}
		for _, user := range users {
			out = append(out, user["email"])
		}
		return out, err
	}
	switch q.Op {
	case "check":
		return true, nil
	case "sysinfo":
		groups, err := rpcList("get_all_groups", -1, -1, nil)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"groups": len(groups)}
		for key, args := range map[string][]any{
			"repos": {"seafile_count_repos"}, "active": {"count_emailusers", "DB"}, "inactive": {"count_inactive_emailusers", "DB"},
			"files": {"get_total_file_number"}, "storage": {"get_total_storage"},
		} {
			if out[key], err = call(args[0].(string), args[1:]...); err != nil || out[key] == nil {
				return nil, errUnsupported
			}
		}
		return out, nil
	case "superusers":
		return emails(rpcList("get_superusers"))
	case "search-users":
		return emails(rpcList("search_emailusers", "DB", q.Name, 0, q.Limit))
	case "users":
		// A missing account is null.
		out := make([]map[string]any, len(q.Emails))
		for i, email := range q.Emails {
			raw, err := call("get_emailuser", email)
			if err != nil {
				return nil, errUnsupported
			}
			if raw == nil {
				continue
			}
			user, err := adminTarget(email)
			if err != nil {
				return nil, err
			}
			info := map[string]any{"email": email, "role": user["role"], "staff": user["is-staff"], "active": user["is-active"], "ctime": user["ctime"]}
			if info["usage"], err = call("seafile_get_user_quota_usage", email); err != nil {
				return nil, errUnsupported
			}
			if info["quota"], err = call("get_user_quota", email); err != nil {
				return nil, errUnsupported
			}
			out[i] = info
		}
		return out, nil
	case "usage":
		return rpcList("list_user_quota_usage")
	case "owned":
		// With the damaged ones, like inactive_user.
		repos, err := rpcList("seafile_list_owned_repos", q.Email, 1, -1, -1)
		out := []any{}
		for _, repo := range repos {
			out = append(out, repo["repo-id"])
		}
		return out, err
	case "user-groups":
		if _, err := adminTarget(q.Email); err != nil {
			return nil, err
		}
		groups, err := rpcList("get_groups", q.Email, 0)
		if err != nil {
			return nil, err
		}
		out := []map[string]any{}
		for _, group := range groups {
			info := groupFields(group)
			if info["staff"], err = rpcTrue("check_group_staff", group["id"], q.Email, 0); err != nil {
				return nil, err
			}
			out = append(out, info)
		}
		return out, nil
	case "shared-in", "shared-out":
		if _, err := adminTarget(q.Email); err != nil {
			return nil, err
		}
		lists := [][]any{{"seafile_list_share_repos", q.Email, "to_email", -1, -1}}
		if q.Op == "shared-out" {
			lists = [][]any{{"seafile_list_share_repos", q.Email, "from_email", -1, -1},
				{"get_group_repos_by_owner", q.Email}, {"list_inner_pub_repos_by_owner", q.Email}}
		}
		out := []map[string]any{}
		for _, list := range lists {
			raw, err := call(list[0].(string), list[1:]...)
			if err != nil {
				return nil, errUnsupported
			}
			repos, err := pick(raw, "repo-id", "repo-name", "name", "user", "size", "encrypted", "file-count", "status", "last-modify",
				"last-modifier", "share-type", "permission", "group-id", "is-virtual", "origin-repo-id", "origin-repo-name", "origin-path")
			if err != nil {
				return nil, err
			}
			for _, repo := range repos {
				user, _ := repo["user"].(string)
				if repo["department"], err = departmentName(user); err != nil {
					return nil, err
				}
				if q.Op == "shared-out" && repo["share-type"] == "group" {
					raw, err := call("get_group", repo["group-id"])
					if err != nil {
						return nil, errUnsupported
					}
					group, _ := raw.(map[string]any)
					repo["group"] = group["group-name"]
				}
				out = append(out, repo)
			}
		}
		return out, nil
	case "libraries":
		if q.Owner == "" && q.Name == "" {
			var order any
			if q.OrderBy != "" {
				order = q.OrderBy
			}
			page, err := rpcList("seafile_get_repo_list", q.Start, q.Limit+1, order, 0)
			if err != nil {
				return nil, err
			}
			page, more := firstPage(page, q.Limit)
			repos, err := adminRepos(page)
			return map[string]any{"more": more, "repos": repos}, err
		}
		method, args := "seafile_get_repo_list", []any{-1, -1, nil, 0}
		if q.Owner != "" {
			if orgs, err := rpcList("get_orgs_by_user", q.Owner); err != nil || len(orgs) > 0 {
				return nil, errUnsupported
			}
			method, args = "seafile_list_owned_repos", []any{q.Owner, 0, -1, -1}
		}
		all, err := rpcList(method, args...)
		if err != nil {
			return nil, err
		}
		system, err := call("get_system_default_repo_id")
		if err != nil {
			return nil, errUnsupported
		}
		found := []map[string]any{}
		for _, repo := range all {
			name, _ := repo["name"].(string)
			if q.Name != "" && (name == "" || !strings.Contains(name, q.Name)) {
				continue
			}
			if repo["repo-id"] == system {
				return nil, errUnsupported // Seahub does list it here.
			}
			found = append(found, repo)
		}
		if len(found) > adminBatch {
			return nil, errUnsupported
		}
		repos, err := adminRepos(found)
		return map[string]any{"repos": repos}, err
	case "search-libraries":
		// AdminSearchLibrary pages through the names first and then the ids.
		start, end := q.Start, q.Start+q.Limit
		page, err := rpcList("seafile_search_repos_by_name", q.Name)
		if err != nil {
			return nil, err
		}
		more := len(page) > end
		if more {
			page = page[start:end]
		} else {
			if start > len(page) {
				page, start = nil, start-len(page)
			} else {
				page, start = page[start:], 0
			}
			byID, err := rpcList("seafile_get_repos_by_id_prefix", q.Name, start, q.Limit+1)
			if err != nil {
				return nil, err
			}
			page, more = firstPage(append(slices.Clone(page), byID...), q.Limit)
		}
		repos, err := adminRepos(page)
		return map[string]any{"more": more, "repos": repos}, err
	case "library":
		repo, err := adminRepo(q.Repo)
		if err != nil {
			return nil, err
		}
		repos, err := adminRepos([]map[string]any{repo})
		if err != nil || len(repos) != 1 {
			return nil, errUnsupported
		}
		return repos[0], nil
	case "trash":
		method, args := "get_trash_repo_list", []any{q.Start, q.Limit + 1}
		if q.Owner != "" {
			method, args = "get_trash_repos_by_owner", []any{q.Owner}
		}
		page, err := rpcList(method, args...)
		if err != nil {
			return nil, err
		}
		more := false
		if q.Owner == "" {
			page, more = firstPage(page, q.Limit)
		}
		out := []map[string]any{}
		for _, repo := range page {
			owner, _ := repo["owner-id"].(string)
			group, err := departmentName(owner)
			if err != nil {
				return nil, err
			}
			out = append(out, map[string]any{"id": repo["repo-id"], "name": repo["repo-name"], "owner": owner, "group": group, "time": repo["del-time"]})
		}
		return map[string]any{"more": more, "repos": out}, nil
	case "groups", "search-groups":
		method, args := "get_all_groups", []any{q.Start, q.Limit + 1, nil}
		if q.Op == "search-groups" {
			method, args = "search_groups", []any{q.Name, q.Start, q.Limit}
		}
		page, err := rpcList(method, args...)
		if err != nil {
			return nil, err
		}
		more := false
		if q.Op == "groups" {
			page, more = firstPage(page, q.Limit)
		}
		out := []map[string]any{}
		for _, group := range page {
			org, err := rpcTrue("is_org_group", group["id"])
			if err != nil || (org && q.Op == "search-groups") {
				return nil, errUnsupported
			}
			if !org {
				out = append(out, groupFields(group))
			}
		}
		return map[string]any{"more": more, "groups": out}, nil
	case "group", "group-libraries":
		group, err := localGroup(q.Group, true)
		if err != nil {
			return nil, err
		}
		out := groupFields(group)
		if q.Op == "group" {
			return out, nil
		}
		repos, err := rpcList("seafile_get_repos_by_group", q.Group)
		if err != nil {
			return nil, err
		}
		list := []map[string]any{}
		for _, repo := range repos {
			user, _ := repo["user"].(string)
			name, err := departmentName(user)
			if err != nil {
				return nil, err
			}
			list = append(list, map[string]any{"id": repo["repo-id"], "name": repo["repo-name"], "size": repo["size"], "user": user,
				"group": name, "permission": repo["permission"], "encrypted": repo["encrypted"]})
		}
		out["libraries"] = list
		return out, nil
	case "targets":
		// Names of the libraries behind links, with the size where the item is a file.
		out := make([]map[string]any, len(q.Items))
		for i, item := range q.Items {
			if !utils.IsValidUUID(item.Repo) {
				return nil, errUnsupported
			}
			raw, err := call("seafile_get_repo", item.Repo)
			repo, _ := raw.(map[string]any)
			if err != nil {
				return nil, errUnsupported
			}
			out[i] = map[string]any{"name": repo["repo-name"]}
			if repo == nil || !strings.HasPrefix(item.Path, "/") || strings.HasSuffix(item.Path, "/") {
				continue
			}
			if id, err := call("seafile_get_file_id_by_path", item.Repo, item.Path); err == nil && id != nil && id != "" {
				if out[i]["size"], err = call("seafile_get_file_size", repo["store-id"], repo["version"], id); err != nil {
					return nil, errUnsupported
				}
			}
		}
		return out, nil
	}
	return nil, errNotRead
}

func adminRepo(id string) (map[string]any, error) {
	raw, err := rpcclient.Call("seafile_get_repo", id)
	repo, _ := raw.(map[string]any)
	system, errSystem := rpcclient.Call("get_system_default_repo_id")
	if name, _ := repo["name"].(string); err != nil || errSystem != nil || id == "" || repo["id"] != id || name == "" ||
		id == system || repo["is-virtual"] != false {
		return nil, errUnsupported
	}
	return repo, nil
}

func webAdminWrite(ctx context.Context, q adminRequest) (any, error) {
	call := rpcclient.Call
	started := false
	change := func(method string, args ...any) error {
		if !started && ctx.Err() != nil {
			return errUnsupported
		}
		started = true
		if result, err := call(method, args...); err != nil || result == float64(-1) {
			return errWriteFailed
		}
		return nil
	}
	number := func(b *bool) int {
		if *b {
			return 1
		}
		return 0
	}
	validQuota := q.Quota == nil || *q.Quota >= 0

	switch q.Op {
	case "user-add":
		if raw, err := call("get_emailuser", q.Email); err != nil || raw != nil || !virtualID.MatchString(q.Email) ||
			q.Password == "" || q.Password == "!" || q.Staff == nil || q.Active == nil || !validQuota {
			return nil, errUnsupported
		}
		err := change("add_emailuser", q.Email, q.Password, number(q.Staff), number(q.Active))
		if err == nil && q.Quota != nil {
			err = change("set_user_quota", q.Email, *q.Quota)
		}
		return true, err
	case "user-update":
		user, err := adminTarget(q.Email)
		if err != nil || q.Password == "!" || !validQuota {
			return nil, errUnsupported
		}
		staff, active := user["is-staff"] == true, user["is-active"] == true
		if q.Staff == nil {
			q.Staff = &staff
		}
		if q.Active == nil {
			q.Active = &active
		}
		password := "!" // keeps the current one
		if q.Password != "" {
			password = q.Password
		}
		if q.Password != "" || !*q.Active {
			err = change("delete_repo_tokens_by_email", q.Email)
			permCache.Clear()
		}
		if err == nil {
			err = change("update_emailuser", "DB", user["id"], password, number(q.Staff), number(q.Active))
		}
		if err == nil && q.Quota != nil {
			err = change("set_user_quota", q.Email, *q.Quota)
		}
		return true, err
	case "user-quota":
		if _, err := adminTarget(q.Email); err != nil || q.Quota == nil || !validQuota {
			return nil, errUnsupported
		}
		return true, change("set_user_quota", q.Email, *q.Quota)
	case "user-delete":
		if _, err := adminTarget(q.Email); err != nil {
			return nil, err
		}
		owned, err := rpcList("seafile_list_owned_repos", q.Email, 0, -1, -1)
		shared, errShared := rpcList("seafile_list_share_repos", q.Email, "to_email", -1, -1)
		if err != nil || errShared != nil || len(owned)+len(shared) > adminBatch {
			return nil, errUnsupported
		}
		for _, repo := range owned {
			if err := change("seafile_destroy_repo", repo["id"]); err != nil {
				return nil, err
			}
		}
		for _, repo := range shared {
			if err := change("seafile_remove_share", repo["repo-id"], repo["user"], q.Email); err != nil {
				return nil, err
			}
		}
		err = change("delete_repo_tokens_by_email", q.Email)
		if err == nil {
			err = change("remove_group_user", q.Email)
		}
		if err == nil {
			err = change("remove_emailuser", "DB", q.Email)
		}
		permCache.Clear()
		return true, err
	case "unlink":
		return true, change("seafile_delete_repo_tokens_by_peer_id", q.Email, q.Device)

	case "group-create":
		// Seahub also accepts a deactivated owner.
		if !userExists(q.Owner) || q.Name == "" || groupNameTaken(q.Name) || ctx.Err() != nil {
			return nil, errUnsupported
		}
		raw, err := call("create_group", q.Name, q.Owner, nil, 0)
		id, _ := raw.(float64)
		if err != nil || id <= 0 {
			return nil, errWriteFailed
		}
		group, err := plainGroup(int(id))
		if err != nil {
			return nil, errWriteFailed
		}
		return groupFields(group), nil
	case "group-rename", "group-transfer", "group-delete", "group-add", "group-check-add", "group-admin", "group-remove":
		// Seahub acts as the owner of the group, who may be deactivated.
		group, err := localGroup(q.Group, q.Op == "group-add" || q.Op == "group-check-add" || q.Op == "group-admin" || q.Op == "group-remove")
		owner, _ := group["creator-name"].(string)
		if err != nil || (q.Op == "group-remove" && q.Email == owner) {
			return nil, errUnsupported
		}
		return webGroups(ctx, groupRequest{User: owner, Op: strings.TrimPrefix(q.Op, "group-"), Group: q.Group, Name: q.Name,
			Email: q.Email, Emails: q.Emails, Admin: q.Admin, forAdmin: true})
	case "group-unshare":
		_, err := plainGroup(q.Group)
		_, errRepo := adminRepo(q.Repo)
		owner, errOwner := call("seafile_get_repo_owner", q.Repo)
		if err != nil || errRepo != nil || errOwner != nil || owner == nil || owner == "" {
			return nil, errUnsupported
		}
		err = change("seafile_group_unshare_repo", q.Repo, q.Group, owner)
		permCache.Clear()
		return true, err

	case "library-create":
		if !userExists(q.Owner) || !validName(q.Name) || ctx.Err() != nil {
			return nil, errUnsupported
		}
		id, err := call("seafile_create_repo", q.Name, "", q.Owner, nil, 2, nil, nil)
		if created, _ := id.(string); err != nil || created == "" {
			return nil, errWriteFailed
		}
		return id, nil
	case "library-update":
		if _, err := adminRepo(q.Repo); err != nil || (q.Name != "" && !validName(q.Name)) ||
			(q.Status != nil && *q.Status != 0 && *q.Status != 1) {
			return nil, errUnsupported
		}
		var err error
		if q.Status != nil {
			err = change("set_repo_status", q.Repo, *q.Status)
		}
		if err == nil && q.Name != "" {
			err = change("seafile_edit_repo", q.Repo, q.Name, "", nil)
		}
		permCache.Clear()
		return true, err
	case "library-delete":
		if _, err := adminRepo(q.Repo); err != nil {
			return nil, err
		}
		err := change("seafile_destroy_repo", q.Repo)
		permCache.Clear()
		return true, err
	case "library-public":
		// How the library is published to everybody, which a transfer has to repeat.
		repos, err := rpcList("list_inner_pub_repos_by_owner", q.Owner)
		if err != nil {
			return nil, err
		}
		for _, repo := range repos {
			if repo["id"] == q.Repo {
				return repo["permission"], nil
			}
		}
		return nil, nil
	case "library-transfer", "library-moved":
		// Name is the permission to publish the library with again.
		if _, err := adminRepo(q.Repo); err != nil || !userExists(q.Owner) || strings.Contains(q.Owner, "@seafile_group") ||
			!slices.Contains([]string{"", "r", "rw"}, q.Name) {
			return nil, errUnsupported
		}
		var err error
		if q.Op == "library-transfer" {
			err = change("seafile_set_repo_owner", q.Repo, q.Owner)
		}
		if err == nil && q.Name != "" {
			err = change("set_inner_pub_repo", q.Repo, q.Name)
		}
		permCache.Clear()
		tokenCache.Clear()
		return true, err

	case "trash-empty":
		if q.Owner != "" {
			return true, change("empty_repo_trash_by_owner", q.Owner)
		}
		return true, change("empty_repo_trash")
	case "trash-restore", "trash-delete":
		if owner, err := call("get_trash_repo_owner", q.Repo); err != nil || owner == nil || owner == "" {
			return nil, errUnsupported
		}
		if q.Op == "trash-restore" {
			return true, change("restore_repo_from_trash", q.Repo)
		}
		return true, change("del_repo_from_trash", q.Repo)
	}
	return nil, errUnsupported
}
