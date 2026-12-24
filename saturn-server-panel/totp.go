package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"time"
)

type totpSetup struct {
	secret  string
	csrf    string
	expires time.Time
}

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func totpCode(key []byte, step int64) string {
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(step)))
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1000000)
}

func checkTOTP(secret, code string, now time.Time, last int64) (int64, bool) {
	key, err := totpEncoding.DecodeString(secret)
	if err != nil || len(key) != 20 || len(code) != 6 {
		return 0, false
	}
	step := now.Unix() / 30
	for _, candidate := range []int64{step, step - 1, step + 1} {
		if candidate > last && subtle.ConstantTimeCompare([]byte(totpCode(key, candidate)), []byte(code)) == 1 {
			return candidate, true
		}
	}
	return 0, false
}

func (p *panel) totpSettings(w http.ResponseWriter, r *http.Request, s session) {
	now := time.Now()
	data := page{View: "totp", CSRF: s.csrf, TOTPEnabled: p.data.TOTPSecret != ""}
	if p.totpPending.csrf == s.csrf && now.Before(p.totpPending.expires) {
		data.TOTPSetup = p.totpPending.secret
	}
	if r.Method == "GET" {
		render(w, 200, data)
		return
	}
	password := r.PostForm.Get("password")
	if !p.allowPasswordAttempt("totp:"+s.csrf, now) {
		data.Error = "Too many attempts. Try again in a minute."
		render(w, 429, data)
		return
	}
	if len(password) > 1024 || subtle.ConstantTimeCompare(hashPassword(password, p.data.Salt), p.data.Hash) != 1 {
		data.Error = "The current password is incorrect."
		render(w, 403, data)
		return
	}
	next := p.data
	switch r.URL.Path {
	case "/settings/totp/start":
		if data.TOTPEnabled {
			http.Error(w, "TOTP is already enabled", 409)
			return
		}
		key := make([]byte, 20)
		rand.Read(key)
		data.TOTPSetup = totpEncoding.EncodeToString(key)
		p.totpPending = totpSetup{data.TOTPSetup, s.csrf, now.Add(10 * time.Minute)}
		delete(p.attempts, "totp:"+s.csrf)
		render(w, 200, data)
		return
	case "/settings/totp/enable":
		step, ok := checkTOTP(data.TOTPSetup, r.PostForm.Get("code"), now, 0)
		if data.TOTPEnabled || !ok {
			data.Error = "Start setup and enter a valid code."
			render(w, 400, data)
			return
		}
		next.TOTPSecret, next.TOTPLast = data.TOTPSetup, step
		next.audit("admin.totp_enabled", "")
	case "/settings/totp/disable":
		_, ok := checkTOTP(next.TOTPSecret, r.PostForm.Get("code"), now, next.TOTPLast)
		if !ok {
			data.Error = "Enter a valid, unused code."
			render(w, 400, data)
			return
		}
		next.TOTPSecret, next.TOTPLast = "", 0
		next.audit("admin.totp_disabled", "")
	}
	if err := atomicWrite(p.dir, next); err != nil {
		data.Error = "Could not save authentication settings."
		render(w, 409, data)
		return
	}
	p.data = next
	p.totpPending = totpSetup{}
	clear(p.sessions)
	delete(p.attempts, "totp:"+s.csrf)
	http.SetCookie(w, &http.Cookie{Name: "saturn_session", Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
