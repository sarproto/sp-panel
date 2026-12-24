package main

import (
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

func TestAuthenticatorEnrollmentAndReplay(t *testing.T) {
	if code := totpCode([]byte("12345678901234567890"), 1); code != "287082" {
		t.Fatalf("unexpected RFC test vector: %s", code)
	}
	const password = "test-administrator-password"
	p := &panel{dir: t.TempDir(), data: state{Login: "admin", Salt: []byte("sample-test-salt-value")},
		sessions: map[string]session{"initial": {time.Now().Add(time.Hour), "csrf"}}}
	p.data.Hash = hashPassword(password, p.data.Salt)
	handler := p.handler()
	post := func(path, sid string, values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if sid != "" {
			req.AddCookie(&http.Cookie{Name: "saturn_session", Value: sid})
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	fields := url.Values{"csrf": {"csrf"}, "password": {password}}
	begin := post("/settings/totp/start", "initial", fields)
	if begin.Code != 200 || p.totpPending.secret == "" {
		t.Fatal("enrollment did not issue a key")
	}
	key, err := totpEncoding.DecodeString(p.totpPending.secret)
	if err != nil {
		t.Fatal(err)
	}
	// Avoid flaking across a 30-second TOTP step boundary during slow PBKDF2 hashing.
	if rem := 30 - (time.Now().Unix() % 30); rem < 5 {
		time.Sleep(time.Duration(rem+1) * time.Second)
	}
	step := time.Now().Unix() / 30
	fields.Set("code", totpCode(key, step-1))
	if post("/settings/totp/enable", "initial", fields).Code != 303 ||
		len(p.sessions) != 0 || p.data.TOTPSecret == "" {
		t.Fatal("enrollment did not activate TOTP and revoke the old session")
	}
	login := url.Values{"login": {"admin"}, "password": {password}}
	if post("/login", "", login).Code != 401 {
		t.Fatal("login bypassed the authenticator")
	}
	login.Set("code", totpCode(key, step))
	result := post("/login", "", login)
	if result.Code != 303 || len(result.Result().Cookies()) != 1 {
		t.Fatal("valid code was rejected")
	}
	raw, err := os.ReadFile(filepath.Join(p.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var reloaded state
	if err := json.Unmarshal(raw, &reloaded); err != nil {
		t.Fatal(err)
	}
	p.data = reloaded
	if post("/login", "", login).Code != 401 {
		t.Fatal("replay succeeded after loading saved state")
	}
	sid := result.Result().Cookies()[0].Value
	fields.Set("csrf", p.sessions[sid].csrf)
	fields.Set("code", totpCode(key, step+1))
	if post("/settings/totp/disable", sid, fields).Code != 303 || p.data.TOTPSecret != "" || len(p.sessions) != 0 {
		t.Fatal("disabling TOTP did not persist or revoke the session")
	}
}
