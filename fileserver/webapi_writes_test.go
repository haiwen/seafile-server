package main

import "testing"

func TestPySplitext(t *testing.T) {
	for name, want := range map[string][2]string{
		"a.txt": {"a", ".txt"}, "a.tar.gz": {"a.tar", ".gz"}, ".bashrc": {".bashrc", ""},
		"..a": {"..a", ""}, "..a.b": {"..a", ".b"}, "noext": {"noext", ""}, "a.": {"a", "."},
	} {
		if b, e := pySplitext(name); b != want[0] || e != want[1] {
			t.Errorf("%q: got %q %q", name, b, e)
		}
	}
}

func TestBatchNames(t *testing.T) {
	for _, names := range [][]string{nil, {""}, {"."}, {".."}, {"a/b"}, {"a", "a"}, {"e\u0301"}, {"a\x00"}} {
		if cleanNames(names) {
			t.Errorf("accepted %q", names)
		}
	}
	if !cleanNames([]string{"a", "é.txt", "..a", `b\c`}) {
		t.Error("rejected valid names")
	}
	for dst, want := range map[string]bool{"/p/a": true, "/p/a/b": true, "/p/ab": false, "/p": false, "/": false} {
		if inside(dst, "/p", []string{"x", "a"}) != want {
			t.Errorf("inside %q", dst)
		}
	}
	taken := map[string]bool{"a.txt": true, "a (1).txt": true}
	if freeName(taken, "a.txt") != "a (2).txt" || freeName(taken, "b") != "b" {
		t.Error("freeName")
	}
}
