package main

import "testing"

func TestWebLibraries(t *testing.T) {
	lib := func(change map[string]any) map[string]any {
		repo := map[string]any{"id": "x", "name": "n", "is-corrupted": false, "is-virtual": false,
			"user": "a@b", "permission": "r", "repo-type": nil}
		for k, v := range change {
			repo[k] = v
		}
		return repo
	}
	for _, c := range []struct {
		section string
		change  map[string]any
		role    string
		want    int // -1: Seahub must answer
	}{
		{"shared", nil, "", 1},
		{"org", nil, "default", 1},
		{"org", nil, "guest", -1},
		{"group", nil, "guest", 1},
		{"mine", map[string]any{"is-virtual": true}, "", 0},
		{"shared", map[string]any{"is-virtual": true}, "", 1},
		{"shared", map[string]any{"repo-type": "wiki"}, "", 0},
		{"group", map[string]any{"is-corrupted": true}, "", -1},
		{"shared", map[string]any{"permission": "custom-1"}, "", -1},
		{"group", map[string]any{"permission": "preview"}, "", -1},
		{"shared", map[string]any{"user": "bad@seafile_group"}, "", -1},
		{"shared", map[string]any{"name": nil}, "", -1},
	} {
		out, err := webLibraries(c.section, []any{lib(c.change)}, c.role)
		if (err != nil) != (c.want < 0) || (err == nil && len(out) != c.want) {
			t.Errorf("%+v: got %v %v", c, out, err)
		}
	}
	if out, err := webLibraries("org", nil, "guest"); err != nil || out == nil || len(out) != 0 {
		t.Errorf("empty list: got %v %v", out, err)
	}
}

func TestWebFilesStaysInAvatarAndThumbnailFolders(t *testing.T) {
	for _, file := range []string{"/etc/passwd", "/x/avatars/../../etc/passwd", "/x/avatars/a\x00", "relative"} {
		if out, err := webClientRead("/files", webRequest{Files: []string{file}}); err == nil {
			t.Errorf("%q: got %v", file, out)
		}
	}
	out, err := webClientRead("/files", webRequest{Files: []string{"/nowhere/avatars/a.png"}})
	if err != nil || out.([]bool)[0] {
		t.Errorf("missing file: got %v %v", out, err)
	}
}
