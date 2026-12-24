package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func resetAdminPassword(dir string, out io.Writer) error {
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return err
	}
	var data state
	if err := json.Unmarshal(raw, &data); err != nil {
		return err
	}
	if data.Login == "" {
		return errors.New("administrator state is invalid")
	}
	password := random(24)
	data.Salt = []byte(random(16))
	data.Hash = hashPassword(password, data.Salt)
	data.TOTPSecret, data.TOTPLast = "", 0
	data.AdminNetworks = nil
	data.audit("admin.password_reset_locally", "")
	if err := atomicWrite(dir, data); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Username: %s\nPassword: %s\n", data.Login, password)
	return err
}

func (p *panel) changePassword(w http.ResponseWriter, r *http.Request, s session) {
	fail := func(status int, message string) {
		render(w, status, page{View: "settings", CSRF: s.csrf, Tokens: p.data.Tokens, Error: message})
	}
	current := r.PostForm.Get("current")
	password := r.PostForm.Get("password")
	if len(password) < 12 || len(password) > 1024 || password != r.PostForm.Get("confirm") {
		fail(400, "Enter and confirm a new password of 12 to 1024 bytes.")
		return
	}
	if current == password {
		fail(400, "Choose a different password.")
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	key := "change:" + ip
	if !p.allowPasswordAttempt(key, time.Now()) {
		fail(429, "Too many attempts. Try again in a minute.")
		return
	}
	if len(current) > 1024 || subtle.ConstantTimeCompare(hashPassword(current, p.data.Salt), p.data.Hash) != 1 {
		p.recordAudit("admin.password_change_failed", "")
		fail(403, "The current password is incorrect.")
		return
	}
	next := p.data
	next.Salt = []byte(random(16))
	next.Hash = hashPassword(password, next.Salt)
	next.audit("admin.password_changed", "")
	if err := atomicWrite(p.dir, next); err != nil {
		fail(409, "Could not save the new password.")
		return
	}
	p.data = next
	clear(p.sessions)
	p.totpPending = totpSetup{}
	delete(p.attempts, key)
	http.SetCookie(w, &http.Cookie{Name: "saturn_session", Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
