package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestAPITokens(t *testing.T) {
	p := &panel{
		dir:      t.TempDir(),
		data:     state{Inbounds: []inbound{{ID: "test-inbound", Clients: []client{{Login: "sample", Password: "private-vpn-secret"}}}}},
		sessions: map[string]session{"browser": {time.Now().Add(time.Minute), "csrf-token"}},
	}
	makeRequest := func(method, path, secret string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if strings.HasPrefix(path, "/settings") || secret == "" {
			req.AddCookie(&http.Cookie{Name: "spui_session", Value: "browser"})
		}
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
		rec := httptest.NewRecorder()
		p.handler().ServeHTTP(rec, req)
		return rec
	}
	form := url.Values{"name": {"monitoring"}}
	if makeRequest("POST", "/settings/tokens", "", form).Code != 403 {
		t.Fatal("missing token-creation CSRF check")
	}
	form.Set("csrf", "csrf-token")
	issued := makeRequest("POST", "/settings/tokens", "", form)
	token := regexp.MustCompile("spui_[0-9a-f]{64}").FindString(issued.Body.String())
	if issued.Code != 201 || token == "" {
		t.Fatal("token not issued")
	}
	saved, err := os.ReadFile(filepath.Join(p.dir, "state.json"))
	if err != nil || strings.Contains(string(saved), token) {
		t.Fatal("clear token persisted")
	}
	var restored state
	if err := json.Unmarshal(saved, &restored); err != nil {
		t.Fatal(err)
	}
	p.data = restored
	if summary := makeRequest("GET", "/settings", "", nil); strings.Contains(summary.Body.String(), token) {
		t.Fatal("issued token was shown twice")
	}
	path := "/api/v1/inbounds/test-inbound/clients"
	p.usage = map[string]map[string]traffic{"test-inbound": {"sample": {17, 5}}}
	if sample := makeRequest("GET", path+"/sample/usage", token, nil); sample.Code != 200 ||
		!strings.Contains(sample.Body.String(), `"inbound":17`) || !strings.Contains(sample.Body.String(), `"sessions":null`) {
		t.Fatal("read token could not fetch saved counters")
	}
	if makeRequest("POST", path+"/sample/usage/reset", token, nil).Code != 403 {
		t.Fatal("read token could reset counters")
	}
	if makeRequest("GET", path, "", nil).Code != 401 {
		t.Fatal("browser session authorized the API")
	}
	result := makeRequest("GET", path, token, nil)
	var clients []apiClient
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &clients) != nil || len(clients) != 1 ||
		clients[0].Login != "sample" || strings.Contains(result.Body.String(), "private-vpn-secret") {
		t.Fatal("unexpected API response or leaked credentials")
	}
	if result := makeRequest("GET", "/api/v1/inbounds", token, nil); result.Code != 200 ||
		!strings.Contains(result.Body.String(), "test-inbound") {
		t.Fatal("inbound list not returned")
	}
	if makeRequest("POST", path, token, nil).Code != 403 {
		t.Fatal("read token permitted a write")
	}
	if makeRequest("GET", path+"/sample/link", token, nil).Code != 403 {
		t.Fatal("read token permitted secret export")
	}
	form.Set("write_clients", "yes")
	manager := makeRequest("POST", "/settings/tokens", "", form)
	managerToken := regexp.MustCompile("spui_[0-9a-f]{64}").FindString(manager.Body.String())
	if manager.Code != 201 || managerToken == "" {
		t.Fatal("client management token not issued")
	}
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+managerToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		p.handler().ServeHTTP(rec, req)
		return rec
	}
	if post(`{"name":"API client","extra":true}`).Code != 400 || post(`{"name":"API client"}{}`).Code != 400 {
		t.Fatal("malformed creation request accepted")
	}
	created := post(`{"name":"API client"}`)
	if created.Code != 201 || len(p.data.Inbounds[0].Clients) != 2 ||
		p.data.Inbounds[0].Clients[1].Name != "API client" || strings.Contains(created.Body.String(), p.data.Inbounds[0].Clients[1].Password) {
		t.Fatal("client API did not apply creation safely")
	}
	form.Set("id", p.data.Tokens[0].ID)
	if makeRequest("POST", "/settings/tokens/revoke", "", form).Code != 303 ||
		makeRequest("GET", path, token, nil).Code != 401 {
		t.Fatal("revoked token still works")
	}
	audit := makeRequest("GET", "/settings/audit", "", nil)
	if audit.Code != 200 || !strings.Contains(audit.Body.String(), "api_token.created") ||
		!strings.Contains(audit.Body.String(), "api_token.revoked") ||
		strings.Contains(audit.Body.String(), token) || strings.Contains(audit.Body.String(), managerToken) {
		t.Fatal("audit failed to show token lifecycle without revealing secrets")
	}
}

func TestAuditRetention(t *testing.T) {
	var data state
	data.audit("old", "")
	for range 128 {
		data.audit("new", "")
	}
	if len(data.Audit) != 128 || data.Audit[0].Action != "new" {
		t.Fatal("audit retention did not discard the oldest event")
	}
}
