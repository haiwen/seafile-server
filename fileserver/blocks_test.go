package main

import (
	"crypto/sha1"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/haiwen/seafile-server/fileserver/blockmgr"
	"github.com/haiwen/seafile-server/fileserver/fsmgr"
)

func TestCommitBlocksToVirtualRepo(t *testing.T) {
	sum := sha1.Sum([]byte("abc"))
	block := hex.EncodeToString(sum[:])
	for _, tc := range []struct {
		op, obj string
		fields  map[string]string
	}{
		{"upload-blks-api", `{"parent_dir": "/"}`, map[string]string{"parent_dir": "/", "file_name": "test.txt", "replace": "1"}},
		{"update-blks-api", `{"parent_dir": "/"}`, map[string]string{"target_file": "/test.txt"}},
		{"update-blks-api", "dummy", map[string]string{"target_file": "/test.txt"}},
	} {
		t.Run(tc.op+" "+tc.obj, func(t *testing.T) {
			b := newFakeBackend(t)
			shared := testDir(t, map[string]string{"test.txt": fsmgr.EmptySha1})
			b.commit(testOriginID, testDir(t, map[string]string{"shared/": shared}))
			b.share("/shared")
			if err := blockmgr.Write(testOriginID, block, strings.NewReader("abc")); err != nil {
				t.Fatal(err)
			}
			b.allow(testVirtualID, tc.op, tc.obj)

			tc.fields["file_size"] = "3"
			tc.fields["blockids"] = `["` + block + `"]`
			url := "/" + tc.op + "/" + testToken
			if rsp := post(t, url, tc.fields, "", ""); rsp.Code != http.StatusBadRequest {
				t.Fatalf("a request without commitonly returned %d", rsp.Code)
			}
			rsp := post(t, url+"?commitonly=true", tc.fields, "", "")
			id := b.id(testVirtualID, "/test.txt")
			if rsp.Code != http.StatusOK || strings.Trim(rsp.Body.String(), `"`) != id {
				t.Fatalf("got %d %s, the file is %s", rsp.Code, rsp.Body, id)
			}
			if file, err := fsmgr.GetSeafile(testOriginID, id); err != nil || !slices.Equal(file.BlkIDs, []string{block}) {
				t.Fatalf("the file cannot be read from the origin store: %v", err)
			}

			// No other write follows, so this commit alone must update the origin and both sizes.
			deadline := time.Now().Add(10 * time.Second)
			for b.id(testOriginID, "/shared/test.txt") != id || !b.sizeIsCurrent(testOriginID) || !b.sizeIsCurrent(testVirtualID) {
				if time.Now().After(deadline) {
					t.Fatal("the origin or a size is outdated")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func TestUpdateBlocksChecks(t *testing.T) {
	b := newFakeBackend(t)
	b.commit(testOriginID, testDir(t, map[string]string{"dir/": fsmgr.EmptySha1}))
	fields := func(target, size, blocks string) map[string]string {
		return map[string]string{"target_file": target, "file_size": size, "blockids": blocks}
	}
	for _, tc := range []struct {
		name, op string
		fields   map[string]string
		code     int
	}{
		{"other operation", "upload-blks-api", fields("/dir/a", "0", "[]"), http.StatusForbidden},
		{"other folder", "update-blks-api", fields("/a", "0", "[]"), http.StatusForbidden},
		{"no target", "update-blks-api", fields("", "0", "[]"), http.StatusBadRequest},
		{"negative size", "update-blks-api", fields("/dir/a", "-1", "[]"), http.StatusBadRequest},
		{"no blocks", "update-blks-api", fields("/dir/a", "0", ""), http.StatusBadRequest},
		{"bad block", "update-blks-api", fields("/dir/a", "1", `["../x"]`), http.StatusBadRequest},
		{"long name", "update-blks-api", fields("/dir/"+strings.Repeat("a", 256), "0", "[]"), http.StatusBadRequest},
		{"new file", "update-blks-api", fields("/dir/a", "0", "[]"), http.StatusOK},
	} {
		b.allow(testOriginID, tc.op, `{"parent_dir": "/dir"}`)
		if rsp := post(t, "/update-blks-api/"+testToken+"?commitonly=true", tc.fields, "", ""); rsp.Code != tc.code {
			t.Errorf("%s: got %d %s, want %d", tc.name, rsp.Code, rsp.Body, tc.code)
		}
	}
}
