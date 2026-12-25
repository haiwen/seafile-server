package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Types that Seahub hands to Pillow unchanged.
var pillowTypes = []string{".jpg", ".jpeg", ".jfif", ".png", ".gif", ".bmp", ".ico", ".tif", ".tiff", ".webp"}

// One image at a time: each may need a few hundred MB.
var pillow = make(chan struct{}, 1)

// thumbnail returns the cached image, or creates it as Seahub's generate_thumbnail does.
// Callers have checked that the user may read the file. After any error Seahub tries itself.
func thumbnail(ctx context.Context, repo map[string]any, id, name string, size int) (any, error) {
	if out, err := cachedThumbnail(id, size); err == nil {
		return out, nil
	}
	if !slices.Contains(pillowTypes, strings.ToLower(path.Ext(name))) || size < 1 || size > 4096 {
		return nil, errUnsupported
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	select {
	case pillow <- struct{}{}:
		defer func() { <-pillow }()
	case <-ctx.Done():
		return nil, errUnsupported
	}
	// Another request may have created it meanwhile.
	if out, err := cachedThumbnail(id, size); err == nil {
		return out, nil
	}
	data, err := createThumbnail(ctx, repo, id, size)
	if err != nil {
		return nil, errUnsupported
	}
	// Seahub sends no Last-Modified with a new thumbnail.
	return map[string]any{"data": data, "mtime": 0}, nil
}

func createThumbnail(ctx context.Context, repo map[string]any, id string, size int) ([]byte, error) {
	store, ok := repo["store-id"].(string)
	if !ok || repo["version"] != float64(1) {
		return nil, errUnsupported
	}
	// Written by export_files.py at Seahub startup.
	raw, err := os.ReadFile("/run/seafile-public/files.json")
	if err != nil {
		return nil, err
	}
	var site struct {
		Thumbnail struct{ MaxBytes, MaxMemory float64 }
	}
	if err := json.Unmarshal(raw, &site); err != nil || site.Thumbnail.MaxBytes <= 0 || site.Thumbnail.MaxMemory <= 0 {
		return nil, errUnsupported
	}
	const cache = "/opt/seafile/seahub-data/thumbnail"
	if err := os.Mkdir(cache, 0755); err != nil && !os.IsExist(err) {
		return nil, err
	}
	dir, err := os.OpenRoot(cache)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	folder := strconv.Itoa(size)
	file := folder + "/" + id
	if _, err := dir.Lstat(file); !os.IsNotExist(err) {
		return nil, errUnsupported // too large for cachedThumbnail
	}
	content, err := fileContent(store, id, uint64(site.Thumbnail.MaxBytes))
	if err != nil || len(content) == 0 {
		return nil, errUnsupported
	}

	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "/opt/webapi/thumbnail.py",
		folder, strconv.FormatFloat(site.Thumbnail.MaxMemory, 'f', -1, 64))
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stdin, cmd.Stdout = bytes.NewReader(content), &out
	if os.Geteuid() == 0 {
		// Image parsers read untrusted files.
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	}
	if err := cmd.Run(); err != nil || out.Len() == 0 || out.Len() > 1<<20 {
		return nil, errUnsupported
	}

	if err := dir.Mkdir(folder, 0755); err != nil && !os.IsExist(err) {
		return nil, err
	}
	temp := folder + "/." + id + ".tmp"
	if err := dir.WriteFile(temp, out.Bytes(), 0644); err != nil {
		dir.Remove(temp)
		return nil, err
	}
	if err := dir.Rename(temp, file); err != nil {
		dir.Remove(temp)
		return nil, err
	}
	// Seahub reads the image through the file server, which counts that without a user.
	sendStatisticMsg(store, "", "web-file-download", uint64(len(content)))
	return out.Bytes(), nil
}
