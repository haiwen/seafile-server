package main

import (
	"bytes"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/haiwen/seafile-server/fileserver/blockmgr"
	"github.com/haiwen/seafile-server/fileserver/fsmgr"
)

func TestRangedUploadLength(t *testing.T) {
	for _, op := range []string{"upload", "update"} {
		t.Run(op, func(t *testing.T) {
			b := newFakeBackend(t)
			old, err := fsmgr.NewSeafile(1, 3, []string{"a9993e364706816aba3e25717850c26c9cd0d89d"})
			if err != nil {
				t.Fatal(err)
			}
			b.commit(testOriginID, testDir(t, map[string]string{"test.txt": old.FileID}))
			b.allow(testOriginID, op, `{"parent_dir": "/"}`)
			send := func(content, contentRange string, code int) string {
				t.Helper()
				rsp := post(t, "/"+op+"-api/"+testToken,
					map[string]string{"parent_dir": "/", "target_file": "/test.txt", "replace": "1"}, content, contentRange)
				if rsp.Code != code {
					t.Fatalf("%s returned %d %s, want %d", contentRange, rsp.Code, rsp.Body, code)
				}
				return rsp.Body.String()
			}
			offset := func(want string) {
				t.Helper()
				if got, err := os.ReadFile(b.tmpFiles["/test.txt"]); err != nil || string(got) != want {
					t.Fatalf("temp file has %q, %v, want %q", got, err, want)
				}
				if b.id(testOriginID, "/test.txt") != old.FileID {
					t.Fatal("the previous file was replaced by an incomplete one")
				}
			}

			// Clients need the offset error to know they must resynchronize,
			// even when the body also has the wrong length.
			badOffset := func() {
				t.Helper()
				body := send("def", "bytes 4-5/6", http.StatusBadRequest)
				if !strings.Contains(body, "Upload offset is invalid") {
					t.Fatalf("unexpected offset error: %s", body)
				}
			}
			badOffset()
			send("ab", "bytes 0-2/6", http.StatusBadRequest)
			if len(b.tmpFiles) != 0 {
				t.Fatal("a rejected first chunk left a temp file")
			}
			send("abc", "bytes 0-2/6", http.StatusOK)
			badOffset()
			offset("abc")
			for _, content := range []string{"d", "defg"} {
				send(content, "bytes 3-5/6", http.StatusBadRequest)
				offset("abc")
			}
			send("def", "bytes 3-5/*", http.StatusBadRequest)
			offset("abc")
			send("def", "bytes 3-5/6", http.StatusOK)

			file, err := fsmgr.GetSeafile(testOriginID, b.id(testOriginID, "/test.txt"))
			if err != nil {
				t.Fatal(err)
			}
			var content bytes.Buffer
			if err := blockmgr.Read(testOriginID, file.BlkIDs[0], &content); err != nil || content.String() != "abcdef" {
				t.Fatalf("stored %q, %v", content.String(), err)
			}
			if len(b.tmpFiles) != 0 {
				t.Fatal("the finished upload left a temp file record")
			}
		})
	}
}
