package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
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

func TestTrafficTotalsAcrossCounterReset(t *testing.T) {
	p := &panel{dir: t.TempDir()}
	first := &endpoint{}
	p.sampleUsage("one", first, []clientMetrics{{Login: "client", Inbound: 100, Outbound: 20}})
	p.sampleUsage("one", first, []clientMetrics{{Login: "client", Inbound: 100, Outbound: 20}})
	p.sampleUsage("one", first, []clientMetrics{{Login: "client", Inbound: 4, Outbound: 23}})
	p.saveUsage()
	reloaded := &panel{dir: p.dir}
	if err := reloaded.loadUsage(); err != nil {
		t.Fatal(err)
	}
	reloaded.sampleUsage("one", &endpoint{}, []clientMetrics{{Login: "client", Inbound: 5, Outbound: 2}})
	if total := reloaded.usage["one"]["client"]; total != (traffic{109, 25}) {
		t.Fatalf("unexpected totals: %+v", total)
	}
}

func TestAdminWorkflow(t *testing.T) {
	password := "test-only password"
	p := &panel{
		dir: t.TempDir(), binary: os.Getenv("SATURN_TEST_ENDPOINT"),
		data:      state{Login: "tester", Salt: []byte("salt stored in state")},
		endpoints: map[string]*endpoint{}, sessions: map[string]session{}, attempts: map[string]attempt{},
	}
	t.Cleanup(p.close)
	p.data.Hash = hashPassword(password, p.data.Salt)
	handler := p.handler()
	var cookie *http.Cookie
	request := func(method, path string, fields url.Values) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(fields.Encode()))
		req.TLS = &tls.ConnectionState{}
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if response := request("GET", "/inbounds", nil); response.Code != 303 || response.Header().Get("Location") != "/login" {
		t.Fatalf("anonymous request: %d", response.Code)
	}
	response := request("POST", "/login", url.Values{"login": {"tester"}, "password": {password}})
	if response.Code != 303 || len(response.Result().Cookies()) != 1 {
		t.Fatalf("login: %d", response.Code)
	}
	cookie = response.Result().Cookies()[0]
	badLogin := request("POST", "/login", url.Values{"login": {"untrusted-form-value"}, "password": {"wrong"}})
	audit := request("GET", "/settings/audit", nil)
	if badLogin.Code != 401 || audit.Code != 200 || !strings.Contains(audit.Body.String(), "sign_in.succeeded") ||
		!strings.Contains(audit.Body.String(), "sign_in.failed") || strings.Contains(audit.Body.String(), "untrusted-form-value") {
		t.Fatal("sign-in audit should report both outcomes without retaining submitted values")
	}
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("HTTPS login did not issue a protected session cookie")
	}
	crossOrigin := httptest.NewRequest(http.MethodPost, "https://panel.example/inbounds", nil)
	crossOrigin.Header.Set("Origin", "https://other.example")
	blocked := httptest.NewRecorder()
	handler.ServeHTTP(blocked, crossOrigin)
	if blocked.Code != 403 {
		t.Fatalf("cross-origin mutation returned %d", blocked.Code)
	}
	add := url.Values{"name": {"Lab <safe>"}, "host": {"127.0.0.1"}, "bind": {"127.0.0.1"}, "port": {freePort(t)}}
	if response := request("POST", "/inbounds", add); response.Code != 403 {
		t.Fatalf("inbound without CSRF: %d", response.Code)
	}
	csrf := p.sessions[cookie.Value].csrf
	add.Set("csrf", csrf)
	if response := request("POST", "/inbounds", add); response.Code != 303 {
		t.Fatalf("add inbound: %d %s", response.Code, response.Body)
	}
	if response := request("GET", "/inbounds", nil); response.Code != 200 || !strings.Contains(response.Body.String(), "Lab &lt;safe&gt;") {
		t.Fatalf("list inbound: %d %s", response.Code, response.Body)
	}
	if p.binary == "" {
		return
	}
	addClient := func(id string) {
		t.Helper()
		response := request("POST", "/clients", url.Values{"csrf": {csrf}, "name": {"First"}, "id": {id}})
		if response.Code != 303 {
			t.Fatalf("add client: %d %s", response.Code, response.Body)
		}
	}
	first := p.data.Inbounds[0].ID
	addClient(first)
	add.Set("port", freePort(t))
	if response := request("POST", "/inbounds", add); response.Code != 303 {
		t.Fatalf("add second inbound: %d", response.Code)
	}
	second := p.data.Inbounds[1].ID
	addClient(second)
	diagnostic := request("GET", "/diagnostics", nil)
	if diagnostic.Code != 200 || strings.Count(diagnostic.Body.String(), "TLS: Verified") != 2 ||
		strings.Count(diagnostic.Body.String(), "Certificate expires") != 2 {
		t.Fatal("diagnostics could not verify both live Endpoint certificates")
	}
	firstClient := p.data.Inbounds[0].Clients[0].Login
	response = request("GET", "/inbounds", nil)
	if !strings.Contains(response.Body.String(), "Copy link") || strings.Contains(response.Body.String(), p.data.Inbounds[0].Clients[0].Password) {
		t.Fatal("expected a copy action and no password in the list")
	}
	values := url.Values{"csrf": {csrf}, "id": {first}, "client": {firstClient}}
	firstProcess := p.endpoints[first]
	values.Set("name", "Renamed client")
	values.Set("tags", "Office, office, <desk>")
	if request("POST", "/clients/rename", values).Code != 303 || p.endpoints[first] != firstProcess ||
		p.data.Inbounds[0].Clients[0].Name != "Renamed client" ||
		strings.Join(p.data.Inbounds[0].Clients[0].Tags, ",") != "Office,<desk>" {
		t.Fatal("client metadata must persist without replacing the Endpoint")
	}
	if response := request("GET", "/inbounds", nil); !strings.Contains(response.Body.String(), "Office &lt;desk&gt;") {
		t.Fatal("expected escaped client tags in the filter")
	}
	response = request("POST", "/clients/link", values)
	if response.Code != 200 || !strings.HasPrefix(response.Body.String(), "saturn://v1?") {
		t.Fatalf("native export returned %d", response.Code)
	}
	var trafficCheck func(bool)
	var rejectLink func(string)
	var validateLink func(string)
	var outboundExercise func(*http.Client, bool)
	var launchClient func(string) *http.Client
	if binary := os.Getenv("SATURN_TEST_CLIENT"); binary != "" {
		firstLink := strings.TrimSpace(response.Body.String())
		values.Set("quota", "1")
		if request("POST", "/clients/quota", values).Code != 303 {
			t.Fatal("could not configure traffic quota")
		}
		values.Set("max_http2", "1")
		if request("POST", "/clients/max-http2", values).Code != 303 {
			t.Fatal("could not configure the native HTTP/2 connection limit")
		}
		secondLink := request("POST", "/clients/link", url.Values{
			"csrf": {csrf}, "id": {second}, "client": {p.data.Inbounds[1].Clients[0].Login},
		})
		if secondLink.Code != 200 {
			t.Fatalf("second native export returned %d", secondLink.Code)
		}
		targetIP := os.Getenv("SATURN_TEST_TARGET_IP")
		if net.ParseIP(targetIP) == nil {
			t.Fatal("SATURN_TEST_TARGET_IP must be a dedicated local integration-test address")
		}
		target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "saturn integration target")
		}))
		_ = target.Listener.Close()
		var err error
		target.Listener, err = net.Listen("tcp", net.JoinHostPort(targetIP, "0"))
		if err != nil {
			t.Fatal(err)
		}
		target.Start()
		t.Cleanup(target.Close)
		rejectLink = func(link string) { launchTunnelClient(t, binary, link, true) }
		validateLink = func(link string) {
			tunnel := startTunnelClient(t, binary, link)
			verifyTraffic(t, tunnel, tunnel, target.URL, true)
		}
		launchClient = func(link string) *http.Client { return startTunnelClient(t, binary, link) }
		outboundExercise = func(tunnel *http.Client, allowed bool) {
			response, err := tunnel.Get(target.URL)
			if err != nil {
				if allowed {
					t.Fatalf("forwarded request failed: %v", err)
				}
				return
			}
			defer response.Body.Close()
			if !allowed || response.StatusCode != 200 {
				t.Fatal("unexpected outbound forwarding result")
			}
		}
		firstTunnel := startTunnelClient(t, binary, firstLink)
		secondTunnel := startTunnelClient(t, binary, strings.TrimSpace(secondLink.Body.String()))
		trafficCheck = func(allowed bool) { verifyTraffic(t, firstTunnel, secondTunnel, target.URL, allowed) }
		trafficCheck(true)
		competing := startTunnelClient(t, binary, firstLink)
		verifyTraffic(t, competing, secondTunnel, target.URL, false)
		trafficCheck(true)
		p.collectUsage(context.Background())
		p.revokeExpired(time.Now())
		trafficCheck(false)
		if p.endpoints[first] != nil || !p.endpoints[second].running() {
			t.Fatal("quota must stop only the affected inbound")
		}
		fixture := &panel{dir: p.dir, data: p.data, binary: p.binary, endpoints: map[string]*endpoint{}}
		if err := fixture.loadUsage(); err != nil {
			t.Fatal(err)
		}
		if err := fixture.start(fixture.data.Inbounds[0], time.Now()); err != nil || fixture.endpoints[first] != nil {
			fixture.close()
			t.Fatal("reopening state must preserve the quota revocation")
		}
		sample := request("GET", "/inbounds/metrics?id="+first, nil)
		var counters []clientMetrics
		if sample.Code != 200 || json.Unmarshal(sample.Body.Bytes(), &counters) != nil || len(counters) != 1 {
			t.Fatalf("native metrics returned %d", sample.Code)
		}
		if counters[0].Login != firstClient || counters[0].Inbound == 0 || counters[0].Outbound == 0 || strings.Contains(sample.Body.String(), `"ip"`) {
			t.Fatal("expected real traffic counts without reporting the client's IP")
		}
		if request("POST", "/clients/reset-usage", values).Code != 303 {
			t.Fatal("reset of exhausted client failed")
		}
		if err := fixture.loadUsage(); err != nil || fixture.usage[first][firstClient] != (traffic{}) {
			t.Fatal("reset total was not persisted")
		}
		restored := startTunnelClient(t, binary, firstLink)
		verifyTraffic(t, restored, secondTunnel, target.URL, true)
		values.Set("quota", "0")
		if request("POST", "/clients/quota", values).Code != 303 || request("POST", "/clients/rotate", values).Code != 303 {
			t.Fatal("could not rotate the credential")
		}
		rotated := request("POST", "/clients/link", values)
		newLink := strings.TrimSpace(rotated.Body.String())
		if rotated.Code != 200 || newLink == firstLink {
			t.Fatal("rotation did not issue a new link")
		}
		launchTunnelClient(t, binary, firstLink, true)
		newCredentials := startTunnelClient(t, binary, newLink)
		verifyTraffic(t, newCredentials, secondTunnel, target.URL, true)
	}
	if request("POST", "/clients/status", values).Code != 303 || p.endpoints[first] != nil || !p.endpoints[second].running() {
		t.Fatal("disabling the last client should stop only its own inbound")
	}
	if trafficCheck != nil {
		reopened := &panel{dir: p.dir}
		if err := reopened.loadUsage(); err != nil {
			t.Fatal(err)
		}
		saved := reopened.usage[first][firstClient]
		if saved.Inbound == 0 || saved.Outbound == 0 {
			t.Fatal("traffic totals did not survive stopping the native process and reopening the state")
		}
		sample := request("GET", "/inbounds/metrics?id="+first, nil)
		if sample.Code != 200 || !strings.Contains(sample.Body.String(), `"sessions":null`) {
			t.Fatal("expected historical traffic with unavailable live sessions")
		}
		values.Set("quota", "0")
		if request("POST", "/clients/quota", values).Code != 303 {
			t.Fatal("could not remove traffic quota")
		}
	}
	if response := request("POST", "/clients/link", values); response.Code != 409 {
		t.Fatalf("disabled client export returned %d", response.Code)
	}
	// Add an impending expiry to the disabled credential, then activate it and
	// let its deadline pass while the other native process remains available.
	deadline := time.Now().Add(2 * time.Second).Truncate(time.Second)
	values.Set("expiry", deadline.UTC().Format("2006-01-02T15:04:05"))
	if request("POST", "/clients/expiry", values).Code != 303 || request("POST", "/clients/status", values).Code != 303 {
		t.Fatal("could not activate client with an expiry")
	}
	if e := p.endpoints[first]; e == nil || !e.running() {
		t.Fatal("client should have access before expiry")
	}
	time.Sleep(time.Until(deadline))
	p.revokeExpired(time.Now())
	if p.endpoints[first] != nil || !p.endpoints[second].running() {
		t.Fatal("expiry should stop only the affected inbound")
	}
	secondValues := url.Values{"csrf": {csrf}, "id": {second}, "names": {"Alpha\r\nBeta"}}
	if request("POST", "/clients/bulk-create", secondValues).Code != 303 || len(p.data.Inbounds[1].Clients) != 3 {
		t.Fatal("bulk creation did not persist both clients")
	}
	group := p.data.Inbounds[1].Clients
	secondValues["selected"] = []string{group[1].Login, group[2].Login, firstClient}
	secondValues.Set("action", "disable")
	beforeBulk := p.endpoints[second]
	if request("POST", "/clients/bulk-status", secondValues).Code != 400 || p.endpoints[second] != beforeBulk {
		t.Fatal("bulk status must reject clients from another Inbound before applying")
	}
	secondValues["selected"] = []string{group[1].Login, group[2].Login}
	if request("POST", "/clients/bulk-status", secondValues).Code != 303 {
		t.Fatal("bulk disable failed")
	}
	group = p.data.Inbounds[1].Clients
	if !group[0].Enabled || group[1].Enabled || group[2].Enabled || !p.endpoints[second].running() || p.endpoints[first] != nil {
		t.Fatal("bulk disable affected the wrong client or Inbound")
	}
	secondValues.Set("action", "enable")
	if request("POST", "/clients/bulk-status", secondValues).Code != 303 ||
		!p.data.Inbounds[1].Clients[1].Enabled || !p.data.Inbounds[1].Clients[2].Enabled {
		t.Fatal("bulk enable failed")
	}
	for _, input := range []struct{ action, key, value string }{
		{"expiry", "bulk_expiry", "2099-01-02T15:04"},
		{"quota", "bulk_quota", "90000"},
		{"max-http2", "bulk_http2", "2"},
		{"tags", "bulk_tags", "Office, lab"},
	} {
		secondValues.Set("action", input.action)
		secondValues.Set(input.key, input.value)
		pid := p.endpoints[second]
		if request("POST", "/clients/bulk-status", secondValues).Code != 303 || !p.endpoints[second].running() {
			t.Fatalf("bulk %s did not apply", input.action)
		}
		if input.action == "tags" && pid != p.endpoints[second] {
			t.Fatal("bulk tags restarted Endpoint")
		}
	}
	group = p.data.Inbounds[1].Clients
	if group[0].QuotaBytes != 0 || !group[0].ExpiresAt.IsZero() || len(group[0].Tags) != 0 {
		t.Fatal("bulk edit affected an unselected client")
	}
	for _, c := range group[1:] {
		if c.QuotaBytes != 90000 || c.MaxHTTP2 != 2 || c.ExpiresAt.Year() != 2099 || strings.Join(c.Tags, ",") != "Office,lab" {
			t.Fatal("bulk edits did not reach all selected clients")
		}
	}
	if validateLink != nil {
		for _, c := range group[1:] {
			secondValues.Set("client", c.Login)
			link := request("POST", "/clients/link", secondValues)
			if link.Code != 200 {
				t.Fatal("selected client could not export a link")
			}
			validateLink(strings.TrimSpace(link.Body.String()))
		}
		secondValues.Set("action", "quota")
		secondValues.Set("bulk_quota", "1")
		if request("POST", "/clients/bulk-status", secondValues).Code != 303 || len(p.endpoints[second].logins) != 1 {
			t.Fatal("the selected clients did not hit their quota")
		}
	}
	remainingTraffic := p.usage[second][group[0].Login]
	secondValues.Set("action", "reset-usage")
	if request("POST", "/clients/bulk-status", secondValues).Code != 303 || len(p.endpoints[second].logins) != 3 {
		t.Fatal("group reset did not restore selected access")
	}
	savedUsage := &panel{dir: p.dir}
	if err := savedUsage.loadUsage(); err != nil {
		t.Fatal(err)
	}
	if savedUsage.usage[second][group[0].Login] != remainingTraffic ||
		savedUsage.usage[second][group[1].Login] != (traffic{}) ||
		savedUsage.usage[second][group[2].Login] != (traffic{}) {
		t.Fatal("group reset did not persist the selected totals independently")
	}
	secondValues.Set("client", group[1].Login)
	oldExport := request("POST", "/clients/link", secondValues)
	if oldExport.Code != 200 {
		t.Fatal("expected a link before deletion")
	}
	secondValues.Set("action", "delete")
	if request("POST", "/clients/bulk-status", secondValues).Code != 303 ||
		len(p.data.Inbounds[1].Clients) != 1 || p.data.Inbounds[1].Clients[0].Login != group[0].Login {
		t.Fatal("bulk deletion must remove only the selected clients")
	}
	if request("POST", "/clients/link", secondValues).Code != 404 {
		t.Fatal("unexpected export for a deleted client")
	}
	if rejectLink != nil {
		rejectLink(strings.TrimSpace(oldExport.Body.String()))
	}
	editValues := url.Values{"csrf": {csrf}, "id": {second}, "name": {"Edited Inbound"}, "bind": {"127.0.0.1"}, "host": {"127.0.0.1"}, "port": {fmt.Sprint(p.data.Inbounds[0].Port)}}
	oldEndpoint := p.endpoints[second]
	if request("POST", "/inbounds/edit", editValues).Code != 409 || p.endpoints[second] != oldEndpoint || !oldEndpoint.running() {
		t.Fatal("conflicting port edit changed the running Endpoint")
	}
	newPort := freePort(t)
	editValues.Set("port", newPort)
	if request("POST", "/inbounds/edit", editValues).Code != 303 || p.endpoints[second] == oldEndpoint ||
		!p.endpoints[second].running() || oldEndpoint.running() {
		t.Fatal("valid port edit did not replace the running Endpoint")
	}
	if rejectLink != nil {
		secondValues.Set("client", group[0].Login)
		kept := request("POST", "/clients/link", secondValues)
		if kept.Code != 200 {
			t.Fatal("the remaining client could not export a link")
		}
		validateLink(strings.TrimSpace(kept.Body.String()))
	}
	editValues.Set("host", "localhost")
	if request("POST", "/inbounds/edit", editValues).Code != 303 || !p.endpoints[second].running() ||
		p.data.Inbounds[1].Host != "localhost" || p.data.Inbounds[1].CertRevision == "" {
		t.Fatal("changing the TLS hostname did not apply a matching certificate")
	}
	values.Set("expiry", "")
	if request("POST", "/clients/expiry", values).Code != 303 || p.endpoints[first] == nil {
		t.Fatal("could not restart the other inbound")
	}
	original := p.data.Inbounds[1].Clients[0]
	sourceProcess := p.endpoints[second]
	copyForm := url.Values{"csrf": {csrf}, "id": {second}, "client": {original.Login}, "destination": {second}}
	if request("POST", "/clients/copy", copyForm).Code != 400 {
		t.Fatal("same-Inbound copy must be rejected")
	}
	copyForm.Set("destination", first)
	if request("POST", "/clients/copy", copyForm).Code != 303 || len(p.data.Inbounds[0].Clients) != 2 ||
		p.endpoints[second] != sourceProcess || !sourceProcess.running() {
		t.Fatal("copy failed or replaced the source Endpoint")
	}
	copied := p.data.Inbounds[0].Clients[1]
	if copied.Login == original.Login || copied.Password == original.Password || copied.Name != original.Name ||
		p.usage[first][copied.Login] != (traffic{}) {
		t.Fatal("copy did not preserve metadata with independent credentials and counters")
	}
	if validateLink != nil {
		copyForm.Set("id", first)
		copyForm.Set("client", copied.Login)
		link := request("POST", "/clients/link", copyForm)
		if link.Code != 200 {
			t.Fatal("copied client could not export a link")
		}
		validateLink(strings.TrimSpace(link.Body.String()))
	}
	editValues.Set("host", "127.0.0.1")
	if request("POST", "/inbounds/edit", editValues).Code != 303 {
		t.Fatal("could not set move target address")
	}
	move := url.Values{"csrf": {csrf}, "id": {first}, "client": {copied.Login}, "destination": {second}}
	beforeMove := request("POST", "/clients/link", move)
	if beforeMove.Code != 200 {
		t.Fatal("expected link before move")
	}
	blockedTarget := p.endpoints[second]
	blockedTarget.stop()
	busy, err := net.Listen("tcp", p.data.Inbounds[1].address())
	if err != nil {
		t.Fatal(err)
	}
	failed := request("POST", "/clients/move", move)
	_ = busy.Close()
	if failed.Code != 409 || !p.endpoints[first].running() || len(p.data.Inbounds[0].Clients) != 2 ||
		len(p.data.Inbounds[1].Clients) != 1 {
		t.Fatal("failed move did not roll back ownership and source access")
	}
	if err := blockedTarget.start(p.binary, p.data.Inbounds[1]); err != nil {
		t.Fatal(err)
	}
	if request("POST", "/clients/move", move).Code != 303 || len(p.data.Inbounds[0].Clients) != 1 ||
		len(p.data.Inbounds[1].Clients) != 2 || p.data.Inbounds[1].Clients[1].Login != copied.Login {
		t.Fatal("move did not transfer the source credential")
	}
	if request("POST", "/clients/link", move).Code != 404 {
		t.Fatal("source still exports the moved client")
	}
	if rejectLink != nil {
		rejectLink(strings.TrimSpace(beforeMove.Body.String()))
		move.Set("id", second)
		afterMove := request("POST", "/clients/link", move)
		if afterMove.Code != 200 || p.usage[second][copied.Login].Inbound == 0 {
			t.Fatal("move lost the link or usage")
		}
		validateLink(strings.TrimSpace(afterMove.Body.String()))
	}
	if launchClient != nil {
		relayForm := url.Values{"csrf": {csrf}, "id": {first}, "name": {"Relay control"}}
		if request("POST", "/clients", relayForm).Code != 303 {
			t.Fatal("could not create relay credential")
		}
		relayClients := p.data.Inbounds[0].Clients
		relayForm.Set("client", relayClients[len(relayClients)-1].Login)
		firstLink := request("POST", "/clients/link", relayForm)
		if firstLink.Code != 200 {
			t.Fatal("could not export relay client")
		}
		relay := launchClient(strings.TrimSpace(firstLink.Body.String()))
		proxy, err := relay.Transport.(*http.Transport).Proxy(nil)
		if err != nil {
			t.Fatal(err)
		}
		if request("POST", "/outbounds", url.Values{"csrf": {csrf}, "name": {"Relay"}, "address": {proxy.Host}}).Code != 303 {
			t.Fatal("could not create outbound")
		}
		id := p.data.Outbounds[0].ID
		probe := request("POST", "/outbounds/check", url.Values{"csrf": {csrf}, "id": {id}, "mode": {"socks"}})
		if probe.Code != 200 || !strings.Contains(probe.Body.String(), "SOCKS5 handshake completed") {
			t.Fatal("outbound check could not negotiate with the official SOCKS listener")
		}
		editValues.Set("outbound", id)
		if request("POST", "/inbounds/edit", editValues).Code != 303 {
			t.Fatal("could not set native SOCKS5 forwarding")
		}
		if request("POST", "/outbounds/delete", url.Values{"csrf": {csrf}, "id": {id}}).Code != 409 {
			t.Fatal("deleting active outbound would break the route")
		}
		move.Set("id", second)
		outward := request("POST", "/clients/link", move)
		if outward.Code != 200 {
			t.Fatal("could not connect to routed Inbound")
		}
		tunnel := launchClient(strings.TrimSpace(outward.Body.String()))
		outboundExercise(tunnel, true)
		unchangedRelay := p.endpoints[first]
		outboundForm := url.Values{"csrf": {csrf}, "id": {id}, "name": {"Renamed relay"}, "address": {proxy.Host}}
		beforeEdit := p.endpoints[second]
		if request("POST", "/outbounds/edit", outboundForm).Code != 303 || p.endpoints[second] != beforeEdit {
			t.Fatal("outbound name edit restarted the linked Inbound")
		}
		outboundForm.Set("disabled", "yes")
		if request("POST", "/outbounds/edit", outboundForm).Code != 303 || !p.data.Outbounds[0].Disabled ||
			p.endpoints[second] == beforeEdit || p.endpoints[first] != unchangedRelay ||
			p.data.Inbounds[1].OutboundID != id {
			t.Fatal("outbound disable changed the binding or affected unrelated Inbounds")
		}
		tunnel = launchClient(strings.TrimSpace(outward.Body.String()))
		outboundExercise(tunnel, false)
		outboundForm.Del("disabled")
		if request("POST", "/outbounds/edit", outboundForm).Code != 303 || p.data.Outbounds[0].Disabled {
			t.Fatal("outbound re-enable did not apply")
		}
		tunnel = launchClient(strings.TrimSpace(outward.Body.String()))
		outboundExercise(tunnel, true)
		relayEndpoint := p.endpoints[first]
		relayEndpoint.stop()
		outboundExercise(tunnel, false)
		if !p.endpoints[second].running() {
			t.Fatal("routed Inbound stopped after relay loss")
		}
		if err := relayEndpoint.start(p.binary, p.data.Inbounds[0]); err != nil {
			t.Fatal(err)
		}
		editValues.Set("outbound", "")
		if request("POST", "/inbounds/edit", editValues).Code != 303 ||
			request("POST", "/outbounds/delete", url.Values{"csrf": {csrf}, "id": {id}}).Code != 303 {
			t.Fatal("could not clear and remove native outbound")
		}
		if request("POST", "/clients", url.Values{"csrf": {csrf}, "id": {first}, "name": {"Direct control"}}).Code != 303 {
			t.Fatal("could not create direct control credential")
		}
		directLogin := p.data.Inbounds[0].Clients[len(p.data.Inbounds[0].Clients)-1].Login
		controlLink := request("POST", "/clients/link", url.Values{"csrf": {csrf}, "id": {first}, "client": {directLogin}})
		if controlLink.Code != 200 {
			t.Fatal("direct control link unavailable")
		}
		control := launchClient(strings.TrimSpace(controlLink.Body.String()))
		unchanged := p.endpoints[first]
		editValues.Set("outbound", blockOutboundID)
		if request("POST", "/inbounds/edit", editValues).Code != 303 || p.endpoints[first] != unchanged {
			t.Fatal("Block route failed or touched the other Inbound")
		}
		blockedLink := request("POST", "/clients/link", move)
		if blockedLink.Code != 200 {
			t.Fatal("Block should retain client authentication")
		}
		blocked := launchClient(strings.TrimSpace(blockedLink.Body.String()))
		outboundExercise(blocked, false)
		outboundExercise(control, true)
	}
	keepProcess, removeProcess := p.endpoints[first], p.endpoints[second]
	certDirectory := p.certDirectory(p.data.Inbounds[1])
	if request("POST", "/inbounds/delete", editValues).Code != 400 || !removeProcess.running() {
		t.Fatal("deletion without confirmation altered the inbound")
	}
	editValues.Set("confirm", "yes")
	if request("POST", "/inbounds/delete", editValues).Code != 303 || p.endpoints[second] != nil ||
		removeProcess.running() || p.endpoints[first] != keepProcess || !keepProcess.running() {
		t.Fatal("deletion affected the wrong Endpoint or left the deleted Endpoint running")
	}
	if _, err := os.Stat(certDirectory); !os.IsNotExist(err) {
		t.Fatal("deleted inbound's certificate directory remains", err)
	}
	if validateLink != nil {
		kept := request("POST", "/clients/link", values)
		if kept.Code != 200 {
			t.Fatal("other inbound lost link export")
		}
		validateLink(strings.TrimSpace(kept.Body.String()))
		issued := request("POST", "/settings/tokens", url.Values{"csrf": {csrf}, "name": {"integration"}, "write_clients": {"yes"}})
		secret := regexp.MustCompile("st_[0-9a-f]{64}").FindString(issued.Body.String())
		if issued.Code != 201 || secret == "" {
			t.Fatal("could not issue API token")
		}
		collection := "/api/v1/inbounds/" + first + "/clients"
		api := func(method, path, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+secret)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec
		}
		created := api("POST", collection, `{"name":"API integration client"}`)
		var record apiClient
		if created.Code != 201 || json.Unmarshal(created.Body.Bytes(), &record) != nil || record.Login == "" {
			t.Fatal("API failed to create client")
		}
		exported := api("GET", collection+"/"+record.Login+"/link", "")
		var link map[string]string
		if exported.Code != 200 || json.Unmarshal(exported.Body.Bytes(), &link) != nil || !strings.HasPrefix(link["link"], "saturn://v1?") {
			t.Fatal("API failed to export native client link")
		}
		endpoint := p.endpoints[first]
		base, err := endpoint.readMetrics(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		endpoint.measureSpeed(time.Now().Add(-10*time.Second), base)
		validateLink(link["link"])
		current, err := endpoint.readMetrics(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		endpoint.measureSpeed(time.Now(), current)
		var vpnCookie *http.Cookie
		portal := func(method, path string, fields url.Values) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, path, strings.NewReader(fields.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if vpnCookie != nil {
				req.AddCookie(vpnCookie)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec
		}
		vpnLogin := portal("POST", "/client/login", url.Values{"login": {record.Login},
			"password": {p.data.Inbounds[0].Clients[len(p.data.Inbounds[0].Clients)-1].Password}})
		if vpnLogin.Code != 303 || len(vpnLogin.Result().Cookies()) != 1 {
			t.Fatal("VPN portal login failed")
		}
		vpnCookie = vpnLogin.Result().Cookies()[0]
		if vpnCookie.Name != "saturn_client" || vpnCookie.Path != "/client" ||
			portal("GET", "/settings", nil).Header().Get("Location") != "/login" {
			t.Fatal("VPN login escaped the client portal")
		}
		clientView := portal("GET", "/client", nil)
		if clientView.Code != 200 || !strings.Contains(clientView.Body.String(), "API integration client") ||
			!strings.Contains(clientView.Body.String(), "B/s received") ||
			strings.Contains(clientView.Body.String(), "Administrative audit") {
			t.Fatal("VPN portal did not render the isolated client view")
		}
		portalForm := url.Values{"csrf": {p.portalSessions[vpnCookie.Value].csrf}, "client": {firstClient}}
		ownLink := portal("POST", "/client/link", portalForm)
		if ownLink.Code != 200 || strings.TrimSpace(ownLink.Body.String()) != link["link"] {
			t.Fatal("portal did not export only the signed-in client's link")
		}
		resource := collection + "/" + record.Login
		sample := api("GET", resource+"/usage", "")
		var measured usageSummary
		if sample.Code != 200 || json.Unmarshal(sample.Body.Bytes(), &measured) != nil ||
			measured.Inbound == 0 || measured.Outbound == 0 || measured.Sessions == nil ||
			measured.Rate == nil || measured.Rate.Inbound <= 0 || measured.Rate.Outbound <= 0 {
			t.Fatal("API did not return native traffic statistics")
		}
		previousEndpoint := p.endpoints[first]
		changed := api("PATCH", resource, `{"name":"Renamed over API","tags":["API","api"]}`)
		if changed.Code != 200 || p.endpoints[first] != previousEndpoint ||
			json.Unmarshal(changed.Body.Bytes(), &record) != nil || record.Name != "Renamed over API" ||
			len(record.Tags) != 1 || record.Tags[0] != "API" {
			t.Fatal("API metadata patch was not applied in-place")
		}
		disabled := api("PATCH", resource, `{"enabled":false,"quota_bytes":4096,"max_http2_connections":2,"expires_at":"2099-01-02T15:04:05Z"}`)
		if disabled.Code != 200 || json.Unmarshal(disabled.Body.Bytes(), &record) != nil || record.Enabled ||
			record.QuotaBytes != 4096 || record.MaxHTTP2 != 2 || record.Expiry == nil || record.Expiry.Year() != 2099 {
			t.Fatal("API access patch did not apply limits")
		}
		if api("GET", resource+"/link", "").Code != 409 {
			t.Fatal("disabled client can still export through API")
		}
		rejectLink(link["link"])
		if result := portal("GET", "/client", nil); result.Code != 200 ||
			!strings.Contains(result.Body.String(), "Disabled") ||
			portal("POST", "/client/link", portalForm).Code != 409 {
			t.Fatal("disabled client should see its status without exporting a link")
		}
		if api("POST", resource+"/usage/reset", "").Code != 204 {
			t.Fatal("API did not reset traffic totals")
		}
		sample = api("GET", resource+"/usage", "")
		measured = usageSummary{}
		if sample.Code != 200 || json.Unmarshal(sample.Body.Bytes(), &measured) != nil ||
			measured.traffic != (traffic{}) || measured.Sessions != nil || measured.Rate != nil {
			t.Fatal("API did not return reset historical traffic totals")
		}
		if request("POST", "/clients/rotate", url.Values{"csrf": {csrf}, "id": {first}, "client": {record.Login}}).Code != 303 ||
			portal("GET", "/client", nil).Header().Get("Location") != "/client/login" {
			t.Fatal("password rotation did not revoke the VPN portal session")
		}
	}
	// Check the state that a fresh panel would load after restart.
	f, err := os.Open(p.dir + "/state.json")
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	var persisted state
	if err != nil || json.Unmarshal(data, &persisted) != nil ||
		len(persisted.Inbounds) != 1 || persisted.Inbounds[0].ID != first {
		t.Fatal("persisted state must contain only the surviving Inbound")
	}
	link := request("POST", "/clients/link", values)
	if link.Code != 200 {
		t.Fatal("expected native link before backup")
	}
	activeProcess := p.endpoints[first]
	if request("POST", "/backups", url.Values{"csrf": {csrf}}).Code != 303 ||
		p.endpoints[first] != activeProcess || !activeProcess.running() {
		t.Fatal("online backup failed or restarted the Endpoint")
	}
	entries, err := os.ReadDir(filepath.Join(p.dir, "backups"))
	if err != nil || len(entries) != 1 {
		t.Fatal("expected a saved backup")
	}
	name := entries[0].Name()
	form := url.Values{"csrf": {csrf}, "name": {name}}
	if request("POST", "/backups/verify", form).Code != 200 {
		t.Fatal("saved archive did not verify")
	}
	download := request("GET", "/backups/download?name="+name, nil)
	if download.Code != 200 || !strings.Contains(download.Header().Get("Content-Disposition"), "attachment") {
		t.Fatal("expected a private archive download")
	}
	if request("GET", "/backups/download?name=../state.json", nil).Code != 404 ||
		request("POST", "/backups/delete", form).Code != 400 {
		t.Fatal("unsafe backup request was not rejected")
	}
	form.Set("confirm", "yes")
	if request("POST", "/backups/delete", form).Code != 303 || request("GET", "/backups/download?name="+name, nil).Code != 404 {
		t.Fatal("archive deletion failed")
	}
	upload := func(content []byte, token string) *httptest.ResponseRecorder {
		var body bytes.Buffer
		m := multipart.NewWriter(&body)
		if err := m.WriteField("csrf", token); err != nil {
			t.Fatal(err)
		}
		part, err := m.CreateFormFile("archive", "untrusted-name.backup")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(content); err != nil {
			t.Fatal(err)
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/backups/import", &body)
		req.Header.Set("Content-Type", m.FormDataContentType())
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if upload(download.Body.Bytes(), "").Code != 403 || upload([]byte("bad archive"), csrf).Code != 400 {
		t.Fatal("unauthorized or malformed upload was accepted")
	}
	if upload(download.Body.Bytes(), csrf).Code != 303 || p.endpoints[first] != activeProcess {
		t.Fatal("verified upload failed or changed the running Endpoint")
	}
	imported, err := os.ReadDir(filepath.Join(p.dir, "backups"))
	if err != nil || len(imported) != 1 || !backupName.MatchString(imported[0].Name()) {
		t.Fatal("import did not publish precisely one archive under a generated name")
	}
	download = request("GET", "/backups/download?name="+imported[0].Name(), nil)
	if download.Code != 200 {
		t.Fatal("imported backup could not be read")
	}
	schedule := url.Values{"csrf": {csrf}, "hours": {"24"}}
	if request("POST", "/backups/schedule", schedule).Code != 303 || p.data.BackupHours != 24 ||
		p.data.NextBackup.IsZero() {
		t.Fatal("daily schedule was not saved")
	}
	due := p.data.NextBackup
	if err := p.runScheduledBackup(context.Background(), due.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := p.runScheduledBackup(context.Background(), due); err != nil {
		t.Fatal(err)
	}
	if err := p.runScheduledBackup(context.Background(), due.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	backups, err := os.ReadDir(filepath.Join(p.dir, "backups"))
	if err != nil || len(backups) != 2 || !p.data.NextBackup.Equal(due.Add(24*time.Hour)) ||
		p.endpoints[first] != activeProcess {
		t.Fatal("schedule must create one archive at its deadline without restarting Endpoint")
	}
	rawSchedule, err := os.ReadFile(filepath.Join(p.dir, "state.json"))
	var scheduleState state
	if err != nil || json.Unmarshal(rawSchedule, &scheduleState) != nil ||
		!scheduleState.NextBackup.Equal(p.data.NextBackup) {
		t.Fatal("next deadline was not persisted")
	}
	runningDir := p.dir
	busyPort, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyPort.Close()
	restoreSource, err := readBackup(filepath.Join(runningDir, "backups", imported[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	restoreSource.State.Inbounds[0].Port = busyPort.Addr().(*net.TCPAddr).Port
	payload, err := json.Marshal(restoreSource)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	badName := "20990102T150405Z-" + random(6) + ".backup"
	if err := writeJSON(filepath.Join(runningDir, "backups"), badName, backupEnvelope{1, hex.EncodeToString(sum[:]), payload}); err != nil {
		t.Fatal(err)
	}
	restoreForm := url.Values{"csrf": {csrf}, "confirm": {"yes"}, "name": {badName}}
	if request("POST", "/backups/restore", restoreForm).Code != 409 || p.dir != runningDir || !activeProcess.running() {
		t.Fatal("failed online restore did not resume prior Endpoint")
	}
	restoreForm.Set("name", imported[0].Name())
	if result := request("POST", "/backups/restore", restoreForm); result.Code != 303 ||
		result.Header().Get("Location") != "/login" || p.dir == runningDir || !p.endpoints[first].running() {
		t.Fatal("online restore did not switch to the validated Endpoint")
	}
	selected, err := activeStateDirectory(runningDir)
	if err != nil || selected != p.dir || request("GET", "/backups", nil).Header().Get("Location") != "/login" {
		t.Fatal("online restore did not persist the selection or revoke the browser session")
	}
	if validateLink != nil {
		validateLink(strings.TrimSpace(link.Body.String()))
	}
	p.close()
	archive := filepath.Join(t.TempDir(), "panel.backup")
	if err := os.WriteFile(archive, download.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	restorePath := filepath.Join(t.TempDir(), "restored")
	if err := restoreBackup(restorePath, archive); err != nil {
		t.Fatal(err)
	}
	restored := &panel{dir: restorePath, binary: p.binary, endpoints: make(map[string]*endpoint)}
	t.Cleanup(restored.close)
	raw, err := os.ReadFile(filepath.Join(restorePath, "state.json"))
	if err != nil || json.Unmarshal(raw, &restored.data) != nil || len(restored.data.Inbounds) != 1 {
		t.Fatal("could not reload restored state")
	}
	if err := restored.loadUsage(); err != nil {
		t.Fatal(err)
	}
	restored.restore()
	if e := restored.endpoints[first]; e == nil || !e.running() {
		t.Fatal("restored Inbound did not start")
	}
	if validateLink != nil {
		validateLink(strings.TrimSpace(link.Body.String()))
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}
