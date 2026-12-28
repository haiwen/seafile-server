package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/haiwen/seafile-server/fileserver/blockmgr"
	"github.com/haiwen/seafile-server/fileserver/fsmgr"
	"github.com/haiwen/seafile-server/fileserver/utils"
)

// Opening, downloading and zipping files for a logged-in user (webapi/files.ts,
// webapi/zip.ts). Every check comes before the audit event, the only effect.
type fileRequest struct {
	User     string
	Repo     string
	Path     string // file, or the folder that holds Names
	Names    []string
	Obj      string // a file version, for history downloads
	Kind     string
	Audit    string // the path Seahub records
	Bytes    uint64 // content read for the page
	OneTime  bool
	Windows  bool
	IP       string
	Agent    string
	Link     string // the shared folder of a public link
	Visitor  string // its logged-in visitor, if any
	Siblings bool
}

// shortcut: larger text files open in Seahub, raise this if the memory of the TypeScript process allows it.
const maxTextPage = 4 << 20

func serveWebFiles(w http.ResponseWriter, r *http.Request) {
	var q fileRequest
	var out any
	err := errUnsupported
	if r.Method == "POST" && json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q) == nil && q.User != "" &&
		utils.IsValidUUID(q.Repo) && !strings.ContainsRune(q.User+q.Path+q.Audit+q.Agent+strings.Join(q.Names, ""), 0) {
		switch r.URL.Path {
		case "/file-token":
			out, err = webFileToken(r.Context(), q)
		case "/file-page":
			out, err = webFilePage(r.Context(), q)
		case "/file-opened":
			if q.Bytes > 0 {
				if repo, e := plainRepo(q.Repo); e == nil {
					sendStatisticMsg(repo["store-id"].(string), q.User, "web-file-download", q.Bytes)
				}
			}
			if q.Audit != "" {
				auditFile("web", q, q.Audit)
			}
			out, err = true, nil
		case "/zip":
			out, err = webZip(r.Context(), q)
		case "/public-zip":
			out, err = publicZip(r.Context(), q)
		}
	}
	replyWebWrite(w, out, err)
}

// auditFile mirrors send_file_access_msg.
func auditFile(from string, q fileRequest, file string) {
	event, _ := json.Marshal(map[string]string{"msg_type": "file-download-" + from, "user_name": q.User,
		"ip": q.IP, "user_agent": q.Agent, "repo_id": q.Repo, "file_path": file})
	_, _ = rpcclient.Call("publish_event", "seahub.audit", string(event))
}

func plainRepo(id string) (map[string]any, error) {
	raw, err := rpcclient.Call("seafile_get_repo", id)
	repo, _ := raw.(map[string]any)
	_, ok := repo["store-id"].(string)
	if err != nil || !ok || repo["id"] != id || repo["encrypted"] != false || repo["is-corrupted"] != false || repo["version"] != float64(1) {
		return nil, errUnsupported
	}
	return repo, nil
}

func webToken(repo, obj, op, user string, oneTime bool) (string, error) {
	once := 0
	if oneTime {
		once = 1
	}
	raw, err := rpcclient.Call("seafile_web_get_access_token", repo, obj, op, user, once)
	token, _ := raw.(string)
	if err != nil || token == "" {
		return "", errUnsupported
	}
	return token, nil
}

func fileID(repo, p string) (string, error) {
	raw, err := rpcclient.Call("seafile_get_file_id_by_path", repo, p)
	id, _ := raw.(string)
	if err != nil || id == "" || p == "/" || !strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return "", errUnsupported
	}
	return id, nil
}

// webFileToken covers ?dl=1 and ?raw=1 of view_lib_file, view_raw_file and
// download_file, which Seahub answers with a redirect to the file server.
func webFileToken(ctx context.Context, q fileRequest) (any, error) {
	if _, err := webRead(ctx, "/ping", webRequest{User: q.User}); err != nil {
		return nil, err
	}
	repo, err := plainRepo(q.Repo)
	if err != nil {
		return nil, err
	}
	folder, op := "/", "view"
	switch q.Kind {
	case "dl", "raw":
		folder = path.Dir(q.Path)
	case "repo-raw":
	case "history":
		// A shared folder must not hand out other objects of the library it belongs to.
		if repo["is-virtual"] != false || !utils.IsObjectIDValid(q.Obj) {
			return nil, errUnsupported
		}
		op = "download"
	default:
		return nil, errUnsupported
	}
	if _, err := folderPerm(q.Repo, folder, q.User); err != nil {
		return nil, err
	}
	id := q.Obj
	if q.Kind != "history" {
		if id, err = fileID(q.Repo, q.Path); err != nil {
			return nil, err
		}
	}
	token := ""
	if q.Kind != "dl" {
		if token, err = webToken(q.Repo, id, op, q.User, q.OneTime); err != nil {
			return nil, err
		}
	}
	auditFile("web", q, q.Audit)
	return map[string]string{"token": token}, nil
}

// webFilePage collects what view_lib_file shows about a file. It has no side effects.
func webFilePage(ctx context.Context, q fileRequest) (any, error) {
	if _, err := webRead(ctx, "/ping", webRequest{User: q.User}); err != nil {
		return nil, err
	}
	repo, err := plainRepo(q.Repo)
	if err != nil {
		return nil, err
	}
	id, err := fileID(q.Repo, q.Path)
	if err != nil {
		return nil, err
	}
	folder := path.Dir(q.Path)
	perm, err := folderPerm(q.Repo, folder, q.User)
	if err != nil {
		return nil, err
	}
	call, store := rpcclient.Call, repo["store-id"].(string)
	rawOwner, err := call("seafile_get_repo_owner", q.Repo)
	owner, _ := rawOwner.(string)
	if err != nil || owner == "" {
		return nil, errUnsupported
	}
	_, staff, err := departmentOwner(owner, q.User)
	if err != nil {
		return nil, errUnsupported
	}
	size, err := call("seafile_get_file_size", store, 1, id)
	if err != nil {
		return nil, errUnsupported
	}
	origin, real := q.Repo, q.Path
	if repo["is-virtual"] != false {
		prefix, _ := repo["origin-path"].(string)
		origin, _ = repo["origin-repo-id"].(string)
		if real = path.Join(prefix, q.Path); !utils.IsValidUUID(origin) || !strings.HasPrefix(prefix, "/") {
			return nil, errUnsupported
		}
	}
	raw, err := call("get_emailuser", q.User)
	account, _ := raw.(map[string]any)
	entry := dirent(store, real)
	if err != nil || entry == nil || entry["obj-id"] != id {
		return nil, errUnsupported
	}
	out := map[string]any{"name": repo["name"], "perm": perm, "staff": account["is-staff"] == true, "repoAdmin": staff || owner == q.User, "size": size,
		"head": repo["head-cmmt-id"], "mtime": entry["mtime"], "modifier": entry["modifier"], "origin": origin, "real": real}
	if q.Siblings {
		dir, err := call("seafile_get_dir_id_by_path", q.Repo, folder)
		if err != nil || dir == nil {
			return nil, errUnsupported
		}
		if out["entries"], err = publicEntries(ctx, q.Repo, dir); err != nil {
			return nil, err
		}
	}
	switch q.Kind {
	case "text":
		if out["text"], err = textContent(store, id); err != nil {
			return nil, err
		}
	case "raw":
		if out["token"], err = webToken(q.Repo, id, "view", q.User, q.OneTime); err != nil {
			return nil, err
		}
	case "":
	default:
		return nil, errUnsupported
	}
	return out, nil
}

// textContent leaves every encoding but UTF-8 to Python.
func textContent(store, id string) (string, error) {
	text, err := fileContent(store, id, maxTextPage)
	if err != nil || !utf8.Valid(text) {
		return "", errUnsupported
	}
	return string(text), nil
}

func fileContent(store, id string, limit uint64) ([]byte, error) {
	file, err := fsmgr.GetSeafile(store, id)
	if err != nil || file.FileSize > limit {
		return nil, errUnsupported
	}
	var buf bytes.Buffer
	for _, block := range file.BlkIDs {
		if err := blockmgr.Read(store, block, &buf); err != nil {
			return nil, errUnsupported
		}
	}
	if uint64(buf.Len()) != file.FileSize {
		return nil, errUnsupported
	}
	return buf.Bytes(), nil
}

// zipName accepts only a direct child, so no name reaches another folder.
func zipName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\x00")
}

func zipObject(q fileRequest, dir string, one map[string]any) string {
	windows := 0
	if q.Windows {
		windows = 1
	}
	obj := map[string]any{"parent_dir": dir, "is_windows": windows}
	if one != nil {
		obj["obj_id"], obj["dir_name"] = one["obj_id"], one["dir_name"]
	} else {
		obj["file_list"] = q.Names
	}
	b, _ := json.Marshal(obj)
	return string(b)
}

func auditZip(from string, q fileRequest, dir string) {
	if len(q.Names) > 10 {
		auditFile(from, q, dir)
		return
	}
	for _, name := range q.Names {
		auditFile(from, q, strings.TrimSuffix(dir, "/")+"/"+name)
	}
}

// webZip mirrors ZipTaskView. One name must be a folder, more may mix files and folders.
func webZip(ctx context.Context, q fileRequest) (any, error) {
	dir := path.Clean(q.Path)
	if !strings.HasPrefix(q.Path, "/") || (q.Path != dir && q.Path != dir+"/") || len(q.Names) == 0 {
		return nil, errUnsupported
	}
	if _, err := webRead(ctx, "/ping", webRequest{User: q.User}); err != nil {
		return nil, err
	}
	if _, err := plainRepo(q.Repo); err != nil {
		return nil, err
	}
	raw, err := rpcclient.Call("seafile_get_dir_id_by_path", q.Repo, dir)
	if err != nil || raw == nil {
		return nil, errUnsupported
	}
	if _, err := folderPerm(q.Repo, dir, q.User); err != nil {
		return nil, err
	}
	op, one := "download-multi", map[string]any(nil)
	if len(q.Names) == 1 {
		full := path.Join(dir, q.Names[0])
		id, err := rpcclient.Call("seafile_get_dir_id_by_path", q.Repo, full)
		if s, _ := id.(string); err != nil || s == "" || !zipName(q.Names[0]) {
			return nil, errUnsupported
		}
		if _, err := folderPerm(q.Repo, full, q.User); err != nil {
			return nil, err
		}
		op, one = "download-dir", map[string]any{"obj_id": id, "dir_name": q.Names[0]}
	} else if err := zipNames(ctx, q, raw); err != nil {
		return nil, err
	}
	token, err := webToken(q.Repo, zipObject(q, q.Path, one), op, q.User, q.OneTime)
	if err != nil {
		return nil, err
	}
	auditZip("web", q, q.Path)
	return map[string]string{"zip_token": token}, nil
}

// zipNames requires every name to exist: Seahub hands out a token that fails otherwise.
func zipNames(ctx context.Context, q fileRequest, dir any) error {
	entries, err := publicEntries(ctx, q.Repo, dir)
	if err != nil {
		return err
	}
	known := map[any]bool{}
	for _, entry := range entries {
		known[entry["name"]] = true
	}
	for _, name := range q.Names {
		if !zipName(name) || !known[name] {
			return errUnsupported
		}
	}
	return nil
}

// publicZip mirrors ShareLinkZipTaskView for a visitor of a plain link: the
// whole folder without Names, else the named entries.
func publicZip(ctx context.Context, q fileRequest) (any, error) {
	raw, err := webPublic(ctx, publicRequest{User: q.User, Repo: q.Repo, Link: q.Link, Path: q.Path, Kind: "list"})
	if err != nil {
		return nil, err
	}
	real, _ := publicPath(q.Link, q.Path)
	id, err := rpcclient.Call("seafile_get_dir_id_by_path", q.Repo, real)
	if s, _ := id.(string); err != nil || s == "" {
		return nil, errUnsupported
	}
	full, visitor := strings.TrimSuffix(real, "/")+"/", q
	visitor.User = q.Visitor
	if q.Names == nil {
		name := path.Base(real)
		if real == "/" {
			name, _ = raw.(map[string]any)["name"].(string)
		}
		obj := zipObject(q, strings.TrimSuffix(path.Dir(real), "/")+"/", map[string]any{"obj_id": id, "dir_name": name})
		token, err := webToken(q.Repo, obj, "download-dir-link", q.User, q.OneTime)
		if err != nil {
			return nil, err
		}
		auditFile("share-link", visitor, full)
		return map[string]string{"zip_token": token}, nil
	}
	if err := zipNames(ctx, q, id); err != nil {
		return nil, err
	}
	token, err := webToken(q.Repo, zipObject(q, full, nil), "download-multi", "", q.OneTime)
	if err != nil {
		return nil, err
	}
	auditZip("share-link", visitor, full)
	return map[string]string{"zip_token": token}, nil
}

// sessionFileUser answers checkFileAccess for a browser session without Seahub,
// or returns "" to ask Seahub as before.
func sessionFileUser(repo, file, cookie, ip, agent string) string {
	if _, err := os.Stat("/opt/webapi/server.js"); err != nil || ip == "" {
		return ""
	}
	req, err := http.NewRequest("GET", "http://127.0.0.1:8091/session", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Cookie", cookie)
	rsp, err := publicClient.Do(req)
	if err != nil {
		return ""
	}
	defer rsp.Body.Close()
	var session struct{ User string }
	if rsp.StatusCode != 200 || json.NewDecoder(rsp.Body).Decode(&session) != nil || session.User == "" {
		return ""
	}
	if agent == "" {
		agent = "Seafile Server" // What Seahub records: the agent of the file server's own request.
	}
	p := "/" + strings.Trim(file, "/")
	if _, err := webFileToken(req.Context(), fileRequest{User: session.User, Repo: repo, Path: p, Kind: "dl", Audit: p, IP: ip, Agent: agent}); err != nil {
		return ""
	}
	return session.User
}
