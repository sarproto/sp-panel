package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalPasswordReset(t *testing.T) {
	dir := t.TempDir()
	original := state{Login: "admin", Salt: []byte("original-salt-value"), Inbounds: []inbound{{ID: "keep"}}}
	original.Hash = hashPassword("original-password", original.Salt)
	if err := atomicWrite(dir, original); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if duplicate, err := lockState(dir); err == nil {
		duplicate()
		unlock()
		t.Fatal("concurrent writer obtained the state lock")
	}
	unlock()
	unlock, err = lockState(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	var output bytes.Buffer
	if err := resetAdminPassword(dir, &output); err != nil {
		t.Fatal(err)
	}
	_, password, found := strings.Cut(output.String(), "Password: ")
	password = strings.TrimSpace(password)
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var restored state
	if !found || len(password) != 48 || json.Unmarshal(raw, &restored) != nil ||
		strings.Contains(string(raw), password) || restored.Login != original.Login ||
		len(restored.Inbounds) != 1 || restored.Inbounds[0].ID != "keep" ||
		subtle.ConstantTimeCompare(restored.Hash, hashPassword(password, restored.Salt)) != 1 {
		t.Fatal("local password recovery did not preserve and update the expected state")
	}
}

func TestAdminPasswordChange(t *testing.T) {
	const old = "old-password-123"
	const replacement = "new-password-456"
	p := &panel{dir: t.TempDir(), data: state{Login: "admin", Salt: []byte("first-salt-for-test")},
		sessions: map[string]session{"a": {time.Now().Add(time.Minute), "csrf"}, "b": {time.Now().Add(time.Minute), "other"}}}
	originalSalt := string(p.data.Salt)
	p.data.Hash = hashPassword(old, p.data.Salt)
	handler := p.handler()
	request := func(method, path, sid string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if sid != "" {
			req.AddCookie(&http.Cookie{Name: "saturn_session", Value: sid})
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}
	form := url.Values{"password": {replacement}, "confirm": {replacement}, "current": {old}}
	if request("POST", "/settings/password", "a", form).Code != 403 {
		t.Fatal("password change accepted without CSRF")
	}
	form.Set("csrf", "csrf")
	form.Set("current", "invalid-password")
	if request("POST", "/settings/password", "a", form).Code != 403 || len(p.sessions) != 2 {
		t.Fatal("password changed without current password")
	}
	form.Set("current", old)
	if result := request("POST", "/settings/password", "a", form); result.Code != 303 || result.Header().Get("Location") != "/login" ||
		len(p.sessions) != 0 || string(p.data.Salt) == originalSalt {
		t.Fatal("password change did not invalidate sessions")
	}
	if request("GET", "/settings", "b", nil).Code != 303 {
		t.Fatal("old session still works")
	}
	raw, err := os.ReadFile(filepath.Join(p.dir, "state.json"))
	if err != nil || strings.Contains(string(raw), replacement) {
		t.Fatal("password persisted in cleartext or missing state")
	}
	var restored state
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	p.data = restored
	if request("POST", "/login", "", url.Values{"login": {"admin"}, "password": {old}}).Code != 401 ||
		request("POST", "/login", "", url.Values{"login": {"admin"}, "password": {replacement}}).Code != 303 {
		t.Fatal("persisted password did not replace the old password")
	}
}
