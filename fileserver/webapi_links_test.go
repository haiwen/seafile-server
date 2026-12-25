package main

import "testing"

func TestLinkRules(t *testing.T) {
	roles := map[string]bool{"default": true, "guest": false}
	for role, want := range map[any]bool{nil: true, "": true, "default": true, "unknown": true, "guest": false} {
		if roleAllows(roles, role) != want {
			t.Errorf("role %v", role)
		}
	}
	if roleAllows(map[string]bool{}, "default") {
		t.Error("no roles must deny")
	}
	links := []string{"", "view_download", "view_only", "edit_download", "edit_only", "view_download_upload"}
	for i, link := range links {
		if !linkPermAllowed("rw", link) || linkPermAllowed("r", link) != (i < 3) {
			t.Errorf("link permission %q", link)
		}
		for _, perm := range []any{nil, "", "admin", "preview", "invisible", "custom-1"} {
			if linkPermAllowed(perm, link) {
				t.Errorf("%v allowed %q", perm, link)
			}
		}
	}
}
