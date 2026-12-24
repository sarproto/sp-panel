package main

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var version = "0.1.0-dev"

//go:embed web/*
var assets embed.FS
var pages = template.Must(template.New("panel.html").Funcs(template.FuncMap{
	"mib": func(value *uint64) float64 { return float64(*value) / (1 << 20) },
}).ParseFS(assets, "web/panel.html"))

func parseTags(value string) ([]string, error) {
	var tags []string
	seen := map[string]bool{}
	for raw := range strings.SplitSeq(value, ",") {
		tag := strings.TrimSpace(raw)
		key := strings.ToLower(tag)
		if tag == "" || seen[key] {
			continue
		}
		if len(tag) > 32 || len(tags) >= 12 {
			return nil, errors.New("Use at most 12 tags, up to 32 bytes each.")
		}
		seen[key] = true
		tags = append(tags, tag)
	}
	return tags, nil
}

type session struct {
	until time.Time
	csrf  string
}
type attempt struct {
	until time.Time
	count int
}

func hashPassword(password string, salt []byte) []byte {
	hash, err := pbkdf2.Key(sha256.New, password, salt, 600000, 32)
	if err != nil {
		panic(err)
	}
	return hash
}

func initialize(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	_, err := os.Stat(filepath.Join(dir, "state.json"))
	if err == nil {
		return errors.New("panel is already initialized")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	password := random(24)
	s := state{Login: "admin-" + random(4), Salt: []byte(random(16))}
	s.Hash = hashPassword(password, s.Salt)
	if err := atomicWrite(dir, s); err != nil {
		return err
	}
	fmt.Printf("Username: %s\nPassword: %s\n", s.Login, password)
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: saturn init|serve|reset-password|backup|verify-backup|restore-backup|version [-state directory]")
	}
	options := flag.NewFlagSet(os.Args[1], flag.ContinueOnError)
	dir := options.String("state", "saturn-state", "Private state directory")
	bind := options.String("listen", "127.0.0.1:8080", "Loopback panel listener")
	vpn := options.String("endpoint", "saturn_endpoint", "Path to Saturn Endpoint")
	tlsCert := options.String("tls-cert", "", "Panel TLS certificate chain")
	tlsKey := options.String("tls-key", "", "Panel TLS certificate key")
	archive := options.String("archive", "", "Private backup file")
	if err := options.Parse(os.Args[2:]); err != nil {
		return err
	}
	if options.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	absolute, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	switch os.Args[1] {
	case "init":
		if err := os.MkdirAll(absolute, 0700); err != nil {
			return err
		}
	case "serve", "reset-password":
	case "backup", "verify-backup", "restore-backup":
		if *archive == "" {
			return errors.New("specify the backup file with -archive")
		}
		if os.Args[1] == "verify-backup" {
			_, err := readBackup(*archive)
			return err
		}
		if os.Args[1] == "restore-backup" {
			return restoreBackup(absolute, *archive)
		}
	case "version":
		fmt.Println("saturn " + version)
		return nil
	default:
		return errors.New("usage: saturn init|serve|reset-password|backup|verify-backup|restore-backup|version")
	}
	unlock, err := lockState(absolute)
	if err != nil {
		return err
	}
	defer unlock()
	if os.Args[1] == "init" {
		return initialize(absolute)
	}
	active, err := activeStateDirectory(absolute)
	if err != nil {
		return err
	}
	if os.Args[1] == "reset-password" {
		return resetAdminPassword(active, os.Stdout)
	}
	if os.Args[1] == "backup" {
		if err := createBackup(active, *archive); err != nil {
			return err
		}
		p := &panel{dir: active}
		raw, err := os.ReadFile(filepath.Join(active, "state.json"))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &p.data); err != nil {
			return err
		}
		p.recordAudit("backup.created_locally", "")
		return nil
	}
	var keyPair tls.Certificate
	useTLS := *tlsCert != "" || *tlsKey != ""
	if useTLS {
		keyPair, err = tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			return fmt.Errorf("load panel TLS certificate: %w", err)
		}
	}
	host, _, err := net.SplitHostPort(*bind)
	if err != nil || net.ParseIP(host) == nil || !useTLS && !net.ParseIP(host).IsLoopback() {
		return errors.New("listen must be an IP address and port; public access requires TLS")
	}
	b, err := os.ReadFile(filepath.Join(active, "state.json"))
	if err != nil {
		return err
	}
	p := &panel{root: absolute, dir: active, endpoints: map[string]*endpoint{}, sessions: map[string]session{}, attempts: map[string]attempt{}}
	if err := json.Unmarshal(b, &p.data); err != nil {
		return err
	}
	if p.data.Login == "" || len(p.data.Hash) != 32 || len(p.data.Salt) < 16 {
		return errors.New("malformed administrator state")
	}
	if err := p.loadUsage(); err != nil {
		return err
	}
	p.binary, err = exec.LookPath(*vpn)
	if err == nil {
		p.binary, err = filepath.Abs(p.binary)
	}
	if err != nil {
		return errors.New("Saturn Endpoint binary is required")
	}
	listener, err := net.Listen("tcp", *bind)
	if err != nil {
		return err
	}
	defer listener.Close()
	p.restore()
	defer p.close()
	p.sampleHost(time.Now())
	server := &http.Server{Handler: p.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	expiryDone := make(chan struct{})
	defer func() {
		cancel()
		<-expiryDone
	}()
	go func() {
		defer close(expiryDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		meter := time.NewTicker(10 * time.Second)
		defer meter.Stop()
		backupTimer := time.NewTicker(time.Minute)
		defer backupTimer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				p.revokeExpired(now)
			case <-meter.C:
				p.collectUsage(ctx)
				p.sampleHost(time.Now())
			case now := <-backupTimer.C:
				if err := p.runScheduledBackup(ctx, now); err != nil {
					log.Printf("scheduled backup: %v", err)
				}
			}
		}
	}()
	go func() {
		<-ctx.Done()
		timeout, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if server.Shutdown(timeout) != nil {
			_ = server.Close()
		}
	}()
	log.Printf("Saturn listening on %s", listener.Addr())
	if useTLS {
		server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{keyPair}, MinVersion: tls.VersionTLS12}
		err = server.ServeTLS(listener, "", "")
	} else {
		err = server.Serve(listener)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type inboundRow struct {
	inbound
	Running bool
}

type page struct {
	Outbounds    []outbound
	Diagnostics  []inboundDiagnostic
	Host         hostSample
	HostHistory  []hostSample
	Portal       portalView
	Allowlist    string
	TOTPEnabled  bool
	TOTPSetup    string
	BackupHours  int
	NextBackup   time.Time
	Backups      []backupRow
	Message      string
	Audit        []auditEvent
	Tokens       []apiToken
	IssuedToken  string
	QuotaReached map[string]bool
	View         string
	CSRF         string
	Error        string
	Rows         []inboundRow
	Now          time.Time
}

func render(w http.ResponseWriter, status int, data page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pages.Execute(w, data); err != nil {
		log.Print("render page failed")
	}
}

func (p *panel) handler() http.Handler {
	safe := http.NewCrossOriginProtection()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if err := safe.Check(r); err != nil {
			http.Error(w, "Cross-origin request", 403)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			p.mu.Lock()
			defer p.mu.Unlock()
			if !adminAllowed(p.data.AdminNetworks, r.RemoteAddr) {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(403)
				_, _ = fmt.Fprintln(w, `{"error":"connection address is not allowed"}`)
				return
			}
			p.serveAPI(w, r)
			return
		}
		if r.Method != "GET" && r.Method != "POST" {
			http.Error(w, "Method not allowed", 405)
			return
		}
		if r.Method == "GET" && (r.URL.Path == "/web/panel.css" || r.URL.Path == "/web/panel.js" || r.URL.Path == "/web/favicon.svg") {
			w.Header().Set("Cache-Control", "public, max-age=3600")
			http.ServeFileFS(w, r, assets, strings.TrimPrefix(r.URL.Path, "/"))
			return
		}
		upload := r.Method == "POST" && r.URL.Path == "/backups/import"
		if !upload {
			r.Body = http.MaxBytesReader(w, r.Body, 16384)
		}
		if r.Method == "POST" && !upload {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Invalid form", 400)
				return
			}
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if r.URL.Path == "/client" || strings.HasPrefix(r.URL.Path, "/client/") {
			p.clientPortal(w, r)
			return
		}
		if !adminAllowed(p.data.AdminNetworks, r.RemoteAddr) {
			http.Error(w, "Connection address is not allowed", 403)
			return
		}
		if r.URL.Path == "/login" {
			p.login(w, r)
			return
		}
		cookie, err := r.Cookie("saturn_session")
		if err != nil || !p.sessions[cookie.Value].until.After(time.Now()) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		s := p.sessions[cookie.Value]
		if upload {
			r.Body = http.MaxBytesReader(w, r.Body, maxBackupBytes+65536)
			if err := r.ParseMultipartForm(0); err != nil {
				http.Error(w, "Missing or oversized backup upload", 400)
				return
			}
			defer r.MultipartForm.RemoveAll()
		}
		if r.Method == "POST" && subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(s.csrf)) != 1 {
			http.Error(w, "Invalid form token", 403)
			return
		}
		if r.Method == "GET" {
			switch r.URL.Path {
			case "/":
				p.page(w, s, "overview", "", 200)
			case "/backups":
				p.backupIndex(w, s, 200, "")
			case "/diagnostics":
				p.diagnostics(w, r, s)
			case "/backups/download":
				p.webBackup(w, r, s)
			case "/inbounds":
				p.page(w, s, "inbounds", "", 200)
			case "/outbounds":
				p.outboundPage(w, s, 200, "")
			case "/inbounds/metrics":
				p.inboundMetrics(w, r)
			case "/settings":
				render(w, 200, page{View: "settings", CSRF: s.csrf, Tokens: p.data.Tokens})
			case "/settings/totp":
				p.totpSettings(w, r, s)
			case "/settings/allowlist":
				p.editAllowlist(w, r, s)
			case "/settings/audit":
				events := slices.Clone(p.data.Audit)
				slices.Reverse(events)
				render(w, 200, page{View: "audit", CSRF: s.csrf, Audit: events})
			default:
				http.NotFound(w, r)
			}
			return
		}
		switch r.URL.Path {
		case "/outbounds/check":
			p.checkOutbound(w, r, s)
		case "/outbounds", "/outbounds/delete", "/outbounds/edit":
			p.editOutbound(w, r, s)
		case "/settings/allowlist":
			p.editAllowlist(w, r, s)
		case "/settings/totp/start", "/settings/totp/enable", "/settings/totp/disable":
			p.totpSettings(w, r, s)
		case "/backups", "/backups/verify", "/backups/delete", "/backups/import", "/backups/schedule", "/backups/restore":
			p.webBackup(w, r, s)
		case "/settings/password":
			p.changePassword(w, r, s)
		case "/settings/tokens", "/settings/tokens/revoke":
			p.editToken(w, r, s)
		case "/logout":
			delete(p.sessions, cookie.Value)
			http.SetCookie(w, &http.Cookie{Name: "saturn_session", Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		case "/inbounds", "/inbounds/edit", "/inbounds/delete", "/inbounds/status", "/clients", "/clients/status", "/clients/bulk-status", "/clients/bulk-create", "/clients/rename", "/clients/rotate", "/clients/copy", "/clients/move", "/clients/expiry", "/clients/quota", "/clients/max-http2", "/clients/reset-usage", "/clients/link":
			p.edit(w, r, s)
		default:
			http.NotFound(w, r)
		}
	})
}

func (p *panel) login(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		render(w, 200, page{View: "login", TOTPEnabled: p.data.TOTPSecret != ""})
		return
	}
	now := time.Now()
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !p.allowPasswordAttempt(ip, now) {
		render(w, 429, page{View: "login", TOTPEnabled: p.data.TOTPSecret != "", Error: "Too many attempts. Try again in a minute."})
		return
	}
	password := r.PostForm.Get("password")
	if len(password) > 1024 {
		p.recordAudit("sign_in.failed", "")
		http.Error(w, "Invalid credentials", 400)
		return
	}
	// Run CPU-intensive PBKDF2-SHA256 without holding p.mu so concurrent requests stay responsive.
	salt := slices.Clone(p.data.Salt)
	expectedHash := slices.Clone(p.data.Hash)
	expectedLogin := p.data.Login
	p.mu.Unlock()
	actual := hashPassword(password, salt)
	p.mu.Lock()
	if subtle.ConstantTimeCompare(actual, expectedHash) != 1 || r.PostForm.Get("login") != expectedLogin {
		p.recordAudit("sign_in.failed", "")
		render(w, 401, page{View: "login", TOTPEnabled: p.data.TOTPSecret != "", Error: "Invalid sign-in details."})
		return
	}
	for key, s := range p.sessions {
		if !s.until.After(now) {
			delete(p.sessions, key)
		}
	}
	if len(p.sessions) >= 128 {
		http.Error(w, "Session limit reached", 429)
		return
	}
	token := random(32)
	if p.data.TOTPSecret != "" {
		step, ok := checkTOTP(p.data.TOTPSecret, r.PostForm.Get("code"), now, p.data.TOTPLast)
		if !ok {
			p.recordAudit("sign_in.failed", "")
			render(w, 401, page{View: "login", TOTPEnabled: true, Error: "Invalid or already used authenticator code."})
			return
		}
		next := p.data
		next.TOTPLast = step
		next.audit("sign_in.succeeded", "")
		if err := atomicWrite(p.dir, next); err != nil {
			http.Error(w, "Could not complete sign-in", 503)
			return
		}
		p.data = next
	} else {
		p.recordAudit("sign_in.succeeded", "")
	}
	delete(p.attempts, ip)
	p.sessions[token] = session{now.Add(8 * time.Hour), random(32)}
	http.SetCookie(w, &http.Cookie{Name: "saturn_session", Value: token, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: 28800})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *panel) allowPasswordAttempt(key string, now time.Time) bool {
	if p.attempts == nil {
		p.attempts = make(map[string]attempt)
	}
	return allowAttempt(p.attempts, key, now)
}

func allowAttempt(attempts map[string]attempt, key string, now time.Time) bool {
	for k, a := range attempts {
		if !a.until.After(now) {
			delete(attempts, k)
		}
	}
	a := attempts[key]
	if a.count >= 5 {
		return false
	}
	if a.count == 0 && len(attempts) >= 256 {
		// Evict the entry expiring soonest so a flood of distinct IPs cannot permanently lock out admins.
		var oldestKey string
		var oldestTime time.Time
		for k, v := range attempts {
			if oldestKey == "" || v.until.Before(oldestTime) {
				oldestKey, oldestTime = k, v.until
			}
		}
		if oldestKey != "" {
			delete(attempts, oldestKey)
		}
	}
	if a.count == 0 {
		a.until = now.Add(time.Minute)
	}
	a.count++
	attempts[key] = a
	return true
}

func (p *panel) page(w http.ResponseWriter, s session, view, message string, status int) {
	data := page{View: view, CSRF: s.csrf, Error: message, Now: time.Now(), QuotaReached: map[string]bool{}}
	data.Outbounds = p.data.Outbounds
	if view == "overview" {
		data.Host = p.hostLatest
		data.HostHistory = slices.Clone(p.hostHistory[max(0, len(p.hostHistory)-12):])
		slices.Reverse(data.HostHistory)
	}
	for _, i := range p.data.Inbounds {
		for _, c := range i.Clients {
			data.QuotaReached[c.Login] = p.overQuota(i.ID, c)
		}
		e := p.endpoints[i.ID]
		data.Rows = append(data.Rows, inboundRow{i, e != nil && e.running()})
	}
	render(w, status, data)
}

func (p *panel) edit(w http.ResponseWriter, r *http.Request, s session) {
	input := r.PostForm.Get
	index := -1
	for n, i := range p.data.Inbounds {
		if i.ID == input("id") {
			index = n
			break
		}
	}
	fail := func(message string, status int) { p.page(w, s, "inbounds", message, status) }
	var next inbound
	var removed []string
	if r.URL.Path == "/inbounds" || r.URL.Path == "/inbounds/edit" {
		var before inbound
		if r.URL.Path == "/inbounds" {
			index = -1
			next = inbound{ID: random(12), Enabled: true}
		} else {
			if index < 0 {
				http.NotFound(w, r)
				return
			}
			before = p.data.Inbounds[index]
			next = before
		}
		port, err := strconv.Atoi(input("port"))
		next.Name, next.Bind, next.Host, next.Port = strings.TrimSpace(input("name")), strings.TrimSpace(input("bind")), strings.TrimSpace(input("host")), port
		if r.PostForm.Has("outbound") {
			next.OutboundID = input("outbound")
		}
		if _, ok := p.proxyAddress(next.OutboundID); !ok {
			fail("Select an available outbound.", 400)
			return
		}
		if err != nil || port < 1024 || port > 65535 || !validHost(next.Host) || net.ParseIP(next.Bind) == nil || next.Name == "" || len(next.Name) > 80 {
			fail("Enter a name, a listen IP, a public host and a port from 1024 to 65535.", 400)
			return
		}
		for _, i := range p.data.Inbounds {
			if i.ID != next.ID && i.Port == next.Port {
				fail("Port is already assigned to another Inbound.", 409)
				return
			}
		}
		e := p.endpoints[next.ID]
		if next.Port != before.Port || e == nil || !e.running() {
			listener, err := net.Listen("tcp", next.address())
			if err != nil {
				fail("Cannot bind the requested address and port.", 409)
				return
			}
			_ = listener.Close()
		}
		if index >= 0 && before.tlsName() != next.tlsName() {
			next.CertRevision = random(8)
		}
	} else {
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		next = p.data.Inbounds[index]
		next.Clients = append([]client(nil), next.Clients...)
		switch r.URL.Path {
		case "/inbounds/delete":
			if input("confirm") != "yes" {
				fail("Confirm that you want to delete this Inbound and its clients.", 400)
				return
			}
			if err := p.applyInbound(index, next, true); err != nil {
				log.Printf("delete Inbound %s: %v", next.ID, err)
				fail("Could not delete the Inbound.", 409)
				return
			}
			http.Redirect(w, r, "/inbounds", http.StatusSeeOther)
			return
		case "/inbounds/status":
			next.Enabled = !next.Enabled
		case "/clients/bulk-status":
			action := input("action")
			update, err := bulkClientUpdate(action, input)
			if err != nil {
				fail(err.Error(), 400)
				return
			}
			if update == nil && action != "delete" && action != "reset-usage" {
				fail("Choose an action for the selected clients.", 400)
				return
			}
			selection := make(map[string]bool)
			for _, login := range r.PostForm["selected"] {
				selection[login] = true
			}
			if len(selection) == 0 {
				fail("Select at least one client.", 400)
				return
			}
			changed := false
			var reset []client
			kept := next.Clients[:0]
			for _, c := range next.Clients {
				if selection[c.Login] {
					delete(selection, c.Login)
					if action == "delete" {
						removed = append(removed, c.Login)
						changed = true
						continue
					}
					if action == "reset-usage" {
						reset = append(reset, c)
					} else {
						changed = update(&c) || changed
					}
				}
				kept = append(kept, c)
			}
			next.Clients = kept
			if len(selection) != 0 {
				fail("A selected client is missing from this Inbound.", 400)
				return
			}
			if action == "reset-usage" {
				if err := p.resetUsage(index, reset, r.Context()); err != nil {
					log.Printf("reset selected client traffic: %v", err)
					fail("Could not reset traffic totals for the selected clients.", 409)
					return
				}
				http.Redirect(w, r, "/inbounds#"+next.ID, http.StatusSeeOther)
				return
			}
			if !changed {
				http.Redirect(w, r, "/inbounds#"+next.ID, http.StatusSeeOther)
				return
			}
			if action == "tags" {
				if err := p.saveInboundMetadata(index, next); err != nil {
					log.Printf("save bulk tags: %v", err)
					fail("Could not save client tags.", 409)
					return
				}
				http.Redirect(w, r, "/inbounds#"+next.ID, http.StatusSeeOther)
				return
			}
		case "/clients/bulk-create":
			var names []string
			for line := range strings.SplitSeq(input("names"), "\n") {
				if name := strings.TrimSpace(line); name != "" {
					names = append(names, name)
				}
			}
			if len(names) == 0 || len(names) > 50 {
				fail("Enter 1 to 50 client names, one per line.", 400)
				return
			}
			for _, name := range names {
				if len(name) > 80 {
					fail("Enter client names up to 80 bytes.", 400)
					return
				}
				next.Clients = append(next.Clients, newClient(name))
			}
		case "/clients":
			name := strings.TrimSpace(input("name"))
			if name == "" || len(name) > 80 {
				fail("Enter a client name up to 80 bytes.", 400)
				return
			}
			next.Clients = append(next.Clients, newClient(name))
		default:
			indexClient := -1
			for n, c := range next.Clients {
				if c.Login == input("client") {
					indexClient = n
					break
				}
			}
			if indexClient < 0 {
				http.NotFound(w, r)
				return
			}
			c := next.Clients[indexClient]
			if r.URL.Path == "/clients/copy" || r.URL.Path == "/clients/move" {
				destination := input("destination")
				for targetIndex, target := range p.data.Inbounds {
					if destination != target.ID || targetIndex == index {
						continue
					}
					if r.URL.Path == "/clients/move" {
						if err := p.moveClient(index, targetIndex, indexClient); err != nil {
							log.Printf("move client to Inbound %s: %v", target.ID, err)
							fail("Could not move the client to the destination Inbound.", 409)
							return
						}
						http.Redirect(w, r, "/inbounds#"+target.ID, http.StatusSeeOther)
						return
					}
					fresh := newClient(c.Name)
					for _, i := range p.data.Inbounds {
						for _, existing := range i.Clients {
							if existing.Login == fresh.Login {
								fail("Generated login conflicts with an existing client. Try again.", 409)
								return
							}
						}
					}
					c.Login, c.Password = fresh.Login, fresh.Password
					c.Tags = slices.Clone(c.Tags)
					target.Clients = append(slices.Clone(target.Clients), c)
					if err := p.apply(targetIndex, target); err != nil {
						log.Printf("copy client to Inbound %s: %v", target.ID, err)
						fail("Could not apply the copy to the destination Inbound.", 409)
						return
					}
					http.Redirect(w, r, "/inbounds#"+target.ID, http.StatusSeeOther)
					return
				}
				fail("Select a different Inbound.", 400)
				return
			}
			if r.URL.Path == "/clients/rename" {
				name := strings.TrimSpace(input("name"))
				if name == "" || len(name) > 80 {
					fail("Enter a client name up to 80 bytes.", 400)
					return
				}
				next.Clients[indexClient].Name = name
				if r.PostForm.Has("tags") {
					tags, err := parseTags(input("tags"))
					if err != nil {
						fail(err.Error(), 400)
						return
					}
					next.Clients[indexClient].Tags = tags
				}
				if err := p.saveInboundMetadata(index, next); err != nil {
					log.Printf("save client name: %v", err)
					fail("Could not save the client name.", 409)
					return
				}
				http.Redirect(w, r, "/inbounds#"+next.ID, http.StatusSeeOther)
				return
			}
			if r.URL.Path == "/clients/reset-usage" {
				if err := p.resetUsage(index, []client{c}, r.Context()); err != nil {
					log.Printf("reset client traffic: %v", err)
					fail("Could not reset the traffic totals.", 409)
					return
				}
				http.Redirect(w, r, "/inbounds#"+next.ID, http.StatusSeeOther)
				return
			}
			if r.URL.Path == "/clients/link" {
				e := p.endpoints[next.ID]
				if !c.allowed(time.Now()) || p.overQuota(next.ID, c) || e == nil || !e.running() {
					http.Error(w, "Connection unavailable", 409)
					return
				}
				link, err := e.link(r.Context(), p.binary, next, c)
				if err != nil {
					http.Error(w, err.Error(), 502)
					return
				}
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = fmt.Fprintln(w, link)
				return
			}
			if r.URL.Path == "/clients/rotate" {
				next.Clients[indexClient].Password = random(24)
			} else if r.URL.Path == "/clients/max-http2" {
				limit, err := strconv.ParseUint(input("max_http2"), 10, 32)
				if err != nil {
					fail("Enter an HTTP/2 connection limit from 0 to 4294967295.", 400)
					return
				}
				next.Clients[indexClient].MaxHTTP2 = uint32(limit)
			} else if r.URL.Path == "/clients/quota" {
				quota, err := strconv.ParseUint(input("quota"), 10, 53)
				if err != nil {
					fail("Enter a whole number of bytes from 0 to 9007199254740991.", 400)
					return
				}
				next.Clients[indexClient].QuotaBytes = quota
			} else if r.URL.Path == "/clients/expiry" {
				var expires time.Time
				if value := input("expiry"); value != "" {
					var err error
					expires, err = time.Parse("2006-01-02T15:04:05", value)
					if err != nil {
						expires, err = time.Parse("2006-01-02T15:04", value)
					}
					if err != nil || expires.Year() < 2000 {
						fail("Enter a valid expiry date in UTC.", 400)
						return
					}
				}
				next.Clients[indexClient].ExpiresAt = expires
			} else {
				next.Clients[indexClient].Enabled = !c.Enabled
			}
		}
	}
	if err := p.apply(index, next); err != nil {
		if r.URL.Path == "/inbounds/edit" && next.CertRevision != p.data.Inbounds[index].CertRevision {
			_ = os.RemoveAll(p.certDirectory(next))
		}
		log.Print("apply inbound ", next.ID, ": ", err)
		fail("Could not apply the configuration. Check the panel log.", 409)
		return
	}
	if len(removed) > 0 {
		for _, login := range removed {
			if _, ok := p.usage[next.ID][login]; ok {
				delete(p.usage[next.ID], login)
				p.usageDirty = true
			}
		}
		p.saveUsage()
	}
	http.Redirect(w, r, "/inbounds#"+next.ID, http.StatusSeeOther)
}
