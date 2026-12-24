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

func TestAdminAllowlist(t *testing.T) {
	p := &panel{dir: t.TempDir(), sessions: map[string]session{"admin": {time.Now().Add(time.Hour), "csrf"}}}
	call := func(method, path, from string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.RemoteAddr = from
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-For", "192.0.2.10")
		req.AddCookie(&http.Cookie{Name: "saturn_session", Value: "admin"})
		w := httptest.NewRecorder()
		p.handler().ServeHTTP(w, req)
		return w
	}
	form := url.Values{"csrf": {"csrf"}, "networks": {"2001:db8::/64"}}
	if call("POST", "/settings/allowlist", "192.0.2.10:54321", form).Code != 400 || len(p.data.AdminNetworks) != 0 {
		t.Fatal("self-lockout was accepted")
	}
	form.Set("networks", "192.0.2.0/24\n2001:db8::1")
	if call("POST", "/settings/allowlist", "192.0.2.10:54321", form).Code != 303 {
		t.Fatal("allowlist update failed")
	}
	raw, err := os.ReadFile(filepath.Join(p.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var restored state
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	p.data = restored
	if call("GET", "/login", "203.0.113.11:54321", nil).Code != 403 ||
		call("GET", "/api/v1/inbounds", "203.0.113.11:54321", nil).Code != 403 {
		t.Fatal("unlisted connection passed the policy with a forwarded header")
	}
	if call("GET", "/settings/allowlist", "[2001:db8::1]:54321", nil).Code != 200 ||
		call("GET", "/settings/allowlist", "[::ffff:192.0.2.10]:54321", nil).Code != 200 {
		t.Fatal("valid IPv6 or IPv4-mapped peer was rejected")
	}
}
