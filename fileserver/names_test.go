package main

import (
	"fmt"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"

	"github.com/haiwen/seafile-server/fileserver/fsmgr"
)

func TestAddNewEntriesKeepsDirectoryOnReplace(t *testing.T) {
	dir := fsmgr.NewDirent("d1", "docs", syscall.S_IFDIR, 1, "u", 0)
	old := fsmgr.NewDirent("f0", "notes.txt", syscall.S_IFREG|0644, 1, "u", 1)
	dents := []*fsmgr.SeafDirent{dir, old}
	newDents := []*fsmgr.SeafDirent{
		fsmgr.NewDirent("f1", "docs", syscall.S_IFREG|0644, 2, "u", 1),
		fsmgr.NewDirent("f2", "notes.txt", syscall.S_IFREG|0644, 2, "u", 1),
	}
	var names []string
	if err := addNewEntries(nil, "u", &dents, newDents, true, &names); err != nil {
		t.Fatal(err)
	}
	got := map[string]*fsmgr.SeafDirent{}
	for _, d := range dents {
		got[d.Name] = d
	}
	if d := got["docs"]; d == nil || !fsmgr.IsDir(d.Mode) {
		t.Fatalf("directory docs was replaced: %+v", d)
	}
	if got["docs (1)"] == nil {
		t.Fatalf("file docs not stored beside the directory: %v", names)
	}
	if d := got["notes.txt"]; d == nil || d.ID != "f2" || len(dents) != 3 {
		t.Fatalf("regular file not replaced: %+v (%d entries)", d, len(dents))
	}

	// A directory may still replace a directory (copy/move with replace).
	names = nil
	newDir := []*fsmgr.SeafDirent{fsmgr.NewDirent("d2", "docs", syscall.S_IFDIR, 3, "u", 0)}
	if err := addNewEntries(nil, "u", &dents, newDir, true, &names); err != nil {
		t.Fatal(err)
	}
	if len(dents) != 3 || names[0] != "docs" {
		t.Fatalf("directory not replaced by directory: %v", names)
	}
}

func TestAddNewEntriesKeepsBatch(t *testing.T) {
	const file, dir = syscall.S_IFREG | 0644, syscall.S_IFDIR | 0644
	for _, tc := range []struct {
		name     string
		existing map[string]uint32
		incoming []string
		replace  bool
		want     []string
	}{
		{"generated first", map[string]uint32{"docs": dir}, []string{"docs", "docs (1)"}, true, []string{"docs (2)", "docs (1)"}},
		{"explicit first", map[string]uint32{"docs": dir}, []string{"docs (1)", "docs"}, true, []string{"docs (1)", "docs (2)"}},
		{"replaced suffix", map[string]uint32{"docs": dir, "docs (1)": file}, []string{"docs", "docs (1)"}, true, []string{"docs (2)", "docs (1)"}},
		{"replaced suffix first", map[string]uint32{"docs": dir, "docs (1)": file}, []string{"docs (1)", "docs"}, true, []string{"docs (1)", "docs (2)"}},
		{"same name twice", map[string]uint32{"a.txt": file}, []string{"a.txt", "a.txt"}, true, []string{"a.txt", "a (1).txt"}},
		{"no replace", map[string]uint32{"a.txt": file}, []string{"a.txt", "a (1).txt"}, false, []string{"a (2).txt", "a (1).txt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dents, incoming []*fsmgr.SeafDirent
			ids := map[string]string{}
			for name, mode := range tc.existing {
				dents = append(dents, fsmgr.NewDirent("old "+name, name, mode, 1, "u", 1))
				ids[name] = "old " + name
			}
			for i, name := range tc.incoming {
				incoming = append(incoming, fsmgr.NewDirent(fmt.Sprint("new ", i), name, file, 1, "u", 1))
				ids[tc.want[i]] = fmt.Sprint("new ", i)
			}
			var names []string
			if err := addNewEntries(nil, "u", &dents, incoming, tc.replace, &names); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(names, tc.want) || len(dents) != len(ids) {
				t.Fatalf("got names %q and %d entries, want %q and %d", names, len(dents), tc.want, len(ids))
			}
			for _, dent := range dents {
				if dent.ID != ids[dent.Name] {
					t.Errorf("%q is %q, want %q", dent.Name, dent.ID, ids[dent.Name])
				}
			}
		})
	}
}

func TestGenUniqueNameLength(t *testing.T) {
	for _, name := range []string{
		"a.txt",
		"a.",
		".bashrc",
		strings.Repeat("a", 255),
		strings.Repeat("a", 251) + ".txt",
		strings.Repeat("é", 125) + ".text",
		strings.Repeat("文", 85),
		strings.Repeat("😀", 62) + "a.html",
		"文." + strings.Repeat("x", 251),
		"." + strings.Repeat("文", 84),
	} {
		taken := map[string]bool{name: true}
		for i := 1; i <= 12; i++ {
			got := genUniqueName(name, taken)
			if got == "" || taken[got] || len(got) > 255 || !utf8.ValidString(got) {
				t.Fatalf("%q number %d: got %q with %d bytes", name, i, got, len(got))
			}
			taken[got] = true
		}
	}
	for name, want := range map[string]string{
		"a.tar.gz":                      "a.tar (1).gz",
		"noext":                         "noext (1)",
		strings.Repeat("文", 84) + ".md": strings.Repeat("文", 82) + " (1).md",
	} {
		if got := genUniqueName(name, map[string]bool{name: true}); got != want {
			t.Errorf("%q: got %q, want %q", name, got, want)
		}
	}
}
