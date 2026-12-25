package main

import "testing"

func TestPublicPath(t *testing.T) {
	for _, c := range [][3]string{
		{"/", "/", "/"}, {"/a", "/", "/a"}, {"/a", "/b/c.txt", "/a/b/c.txt"}, {"/", "/..b", "/..b"},
		{"/a", "/..", ""}, {"/a", "/../b", ""}, {"/a", "/b/../../c", ""}, {"/a", "/./b", ""}, {"/a", "/b//c", ""},
		{"/a", "/b/", ""}, {"/a", "b", ""}, {"/a", "", ""}, {"/a/", "/b", ""}, {"a", "/b", ""}, {"/a", "/b\x00", ""},
	} {
		if got, ok := publicPath(c[0], c[1]); got != c[2] || ok != (c[2] != "") {
			t.Errorf("%q %q: got %q %v", c[0], c[1], got, ok)
		}
	}
}
