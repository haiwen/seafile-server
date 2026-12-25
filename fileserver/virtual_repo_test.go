package main

import (
	"testing"

	"github.com/haiwen/seafile-server/fileserver/fsmgr"
)

func TestMergeAfterAncestorRename(t *testing.T) {
	file := func(n string) string { return n + "a9993e364706816aba3e25717850c26c9cd0d89"[:39] }
	// tree returns a root with the shared folder at <top>/B/C and a file beside it.
	tree := func(top, shared string) string {
		b := testDir(t, map[string]string{"C/": shared, "sibling": file("0")})
		return testDir(t, map[string]string{top + "/": testDir(t, map[string]string{"B/": b})})
	}
	check := func(t *testing.T, b *fakeBackend, path, want string) {
		t.Helper()
		if got := b.info(testVirtualID).Path; got != path {
			t.Fatalf("shared folder is at %q, want %q", got, path)
		}
		if b.id(testOriginID, path) != want || b.id(testVirtualID, "/") != want {
			t.Fatalf("origin has %s, virtual repo has %s, want %s", b.id(testOriginID, path), b.id(testVirtualID, "/"), want)
		}
		if b.id(testOriginID, "/X/B/sibling") != file("0") {
			t.Fatal("the file beside the shared folder is lost")
		}
	}

	for _, tc := range []struct {
		name                   string
		originEdit, sharedEdit bool
	}{{"unchanged", false, false}, {"origin changed", true, false}, {"share changed", false, true}, {"both changed", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFakeBackend(t)
			entries := map[string]string{"old": file("1")}
			old := testDir(t, entries)
			b.commit(testOriginID, tree("A", old))
			b.share("/A/B/C")
			shared := old
			if tc.originEdit {
				entries["origin"] = file("2")
				shared = testDir(t, entries)
				b.commit(testOriginID, tree("A", shared))
			}
			if tc.sharedEdit {
				b.commit(testVirtualID, testDir(t, map[string]string{"old": file("1"), "shared": file("3")}))
				entries["shared"] = file("3")
			}
			b.commit(testOriginID, tree("X", shared))

			if err := mergeRepo(testVirtualID); err != nil {
				t.Fatal(err)
			}
			for name, id := range entries {
				if b.id(testOriginID, "/X/B/C/"+name) != id {
					t.Fatalf("%s is missing after the merge", name)
				}
			}
			check(t, b, "/X/B/C", b.id(testVirtualID, "/"))

			// A later merge, with only the stored path to go by.
			second := testDir(t, map[string]string{"second": file("4")})
			b.commit(testVirtualID, second)
			if err := mergeRepo(testVirtualID); err != nil {
				t.Fatal(err)
			}
			check(t, b, "/X/B/C", second)
		})
	}

	t.Run("failed update", func(t *testing.T) {
		b := newFakeBackend(t)
		b.commit(testOriginID, tree("A", fsmgr.EmptySha1))
		b.share("/A/B/C")
		b.commit(testVirtualID, testDir(t, map[string]string{"new": file("1")}))
		b.commit(testOriginID, tree("X", fsmgr.EmptySha1))
		b.failPath = true
		if err := mergeRepo(testVirtualID); err == nil {
			t.Fatal("the failed path update was not reported")
		}
		if b.info(testVirtualID).Path != "/A/B/C" || b.id(testOriginID, "/X/B/C") != fsmgr.EmptySha1 {
			t.Fatal("merged although the path was not saved")
		}
		b.failPath = false
		if err := mergeRepo(testVirtualID); err != nil {
			t.Fatal(err)
		}
		check(t, b, "/X/B/C", b.id(testVirtualID, "/"))
	})
}
