package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"time"
)

type portalSession struct {
	until                time.Time
	csrf, inbound, login string
	credential           [32]byte
}

type portalView struct {
	Name, Status string
	Quota        uint64
	Remaining    *uint64
	Expiry       time.Time
	Access       bool
	Usage        *usageSummary
}

func (p *panel) clientPortal(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	if r.URL.Path == "/client/login" {
		view := page{View: "portal-login"}
		if r.Method == "GET" {
			render(w, 200, view)
			return
		}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		if p.portalAttempts == nil {
			p.portalAttempts = make(map[string]attempt)
		}
		if !allowAttempt(p.portalAttempts, ip, now) {
			view.Error = "Too many attempts. Try again in a minute."
			render(w, 429, view)
			return
		}
		login, password := r.PostForm.Get("login"), r.PostForm.Get("password")
		session := portalSession{}
		matches := 0
		if len(login) > 0 && len(login) <= 128 && len(password) > 0 && len(password) <= 1024 {
			digest := sha256.Sum256([]byte(password))
			for _, i := range p.data.Inbounds {
				for _, c := range i.Clients {
					if c.Login != login {
						continue
					}
					matches++
					candidate := sha256.Sum256([]byte(c.Password))
					if subtle.ConstantTimeCompare(digest[:], candidate[:]) == 1 {
						session = portalSession{now.Add(2 * time.Hour), random(24), i.ID, c.Login, digest}
					}
				}
			}
		}
		if matches != 1 || session.login == "" {
			view.Error = "Invalid VPN login or password."
			render(w, 401, view)
			return
		}
		if p.portalSessions == nil {
			p.portalSessions = make(map[string]portalSession)
		}
		for key, s := range p.portalSessions {
			if !s.until.After(now) {
				delete(p.portalSessions, key)
			}
		}
		if len(p.portalSessions) >= 256 {
			http.Error(w, "Session limit reached", 429)
			return
		}
		delete(p.portalAttempts, ip)
		token := random(32)
		p.portalSessions[token] = session
		http.SetCookie(w, &http.Cookie{Name: "saturn_client", Value: token, Path: "/client", MaxAge: 7200, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/client", http.StatusSeeOther)
		return
	}
	cookie, err := r.Cookie("saturn_client")
	if err != nil || !p.portalSessions[cookie.Value].until.After(now) {
		http.Redirect(w, r, "/client/login", http.StatusSeeOther)
		return
	}
	session := p.portalSessions[cookie.Value]
	if r.Method == "POST" && subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(session.csrf)) != 1 {
		http.Error(w, "Invalid form token", 403)
		return
	}
	if r.Method == "POST" && r.URL.Path == "/client/logout" {
		delete(p.portalSessions, cookie.Value)
		http.SetCookie(w, &http.Cookie{Name: "saturn_client", Path: "/client", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/client/login", http.StatusSeeOther)
		return
	}
	for _, i := range p.data.Inbounds {
		if i.ID != session.inbound {
			continue
		}
		for _, c := range i.Clients {
			if c.Login != session.login || sha256.Sum256([]byte(c.Password)) != session.credential {
				continue
			}
			e := p.endpoints[i.ID]
			if r.Method == "POST" && r.URL.Path == "/client/link" {
				if !i.Enabled || !c.allowed(now) || p.overQuota(i.ID, c) || e == nil || !e.running() {
					http.Error(w, "Connection unavailable", 409)
					return
				}
				link, err := e.link(r.Context(), p.binary, i, c)
				if err != nil {
					http.Error(w, "Link export failed", 502)
					return
				}
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = fmt.Fprintln(w, link)
				return
			}
			if r.Method != "GET" || r.URL.Path != "/client" {
				http.NotFound(w, r)
				return
			}
			view := portalView{Name: c.Name, Quota: c.QuotaBytes, Expiry: c.ExpiresAt}
			for _, row := range p.usageSummariesReadOnly(r.Context(), i) {
				if row.Login == c.Login {
					view.Usage = &row
					if c.QuotaBytes > 0 {
						remaining := uint64(0)
						if !p.overQuota(i.ID, c) {
							remaining = c.QuotaBytes - row.Inbound - row.Outbound
						}
						view.Remaining = &remaining
					}
					break
				}
			}
			switch {
			case !i.Enabled || !c.Enabled:
				view.Status = "Disabled"
			case !c.allowed(now):
				view.Status = "Expired"
			case p.overQuota(i.ID, c):
				view.Status = "Quota reached"
			case e == nil || !e.running():
				view.Status = "Connection unavailable"
			default:
				view.Status = "Active"
				view.Access = true
			}
			render(w, 200, page{View: "portal", CSRF: session.csrf, Portal: view})
			return
		}
	}
	delete(p.portalSessions, cookie.Value)
	http.Redirect(w, r, "/client/login", http.StatusSeeOther)
}
