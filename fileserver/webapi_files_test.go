package main

import "testing"

func TestZipName(t *testing.T) {
	for name, want := range map[string]bool{
		"a": true, "..a": true, "a b&'\"<": true, "": false, ".": false, "..": false, "a/b": false, "../a": false, "/a": false, "a/": false, "a\x00": false,
	} {
		if zipName(name) != want {
			t.Errorf("%q: want %v", name, want)
		}
	}
}
