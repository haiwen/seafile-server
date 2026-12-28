package main

import (
	"bytes"
	"mime/multipart"
	"net/http/httptest"
	"testing"
)

// post sends a multipart form through the router. A content range makes content a part of the file.
func post(t *testing.T, url string, fields map[string]string, content, contentRange string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for name, value := range fields {
		form.WriteField(name, value)
	}
	if content != "" {
		part, err := form.CreateFormFile("file", "test.txt")
		if err != nil {
			t.Fatal(err)
		}
		part.Write([]byte(content))
	}
	form.Close()
	r := httptest.NewRequest("POST", url, &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	if contentRange != "" {
		r.Header.Set("Content-Range", contentRange)
		r.Header.Set("Content-Disposition", "attachment; filename=test.txt")
	}
	rsp := httptest.NewRecorder()
	newHTTPRouter().ServeHTTP(rsp, r)
	return rsp
}

const testToken = "11111111-1111-4111-8111-111111111111"

func (b *fakeBackend) allow(repoID, op, obj string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens[testToken] = map[string]string{"repo-id": repoID, "op": op, "obj-id": obj, "username": "u"}
}
