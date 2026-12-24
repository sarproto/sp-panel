package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

const publicIPService = "https://api64.ipify.org"

func socksHandshake(ctx context.Context, address string) (time.Duration, error) {
	start := time.Now()
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return 0, err
	}
	var response [2]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return 0, err
	}
	if response != [2]byte{5, 0} {
		return 0, errors.New("SOCKS5 no-auth negotiation refused")
	}
	return time.Since(start), nil
}

func outboundPublicIP(ctx context.Context, client *http.Client, endpoint string) (netip.Addr, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	res, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 129))
	if err != nil || res.StatusCode != 200 || len(data) > 128 {
		return netip.Addr{}, errors.New("unexpected public IP response")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(data)))
	if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return netip.Addr{}, errors.New("invalid public IP response")
	}
	return ip, nil
}

// The caller owns p.mu. Probe only the selected snapshot, without blocking control operations.
func (p *panel) checkOutbound(w http.ResponseWriter, r *http.Request, s session) {
	id := r.PostForm.Get("id")
	mode := r.PostForm.Get("mode")
	index := slices.IndexFunc(p.data.Outbounds, func(o outbound) bool { return o.ID == id })
	if index < 0 {
		http.NotFound(w, r)
		return
	}
	address := p.data.Outbounds[index].Address
	if !validProxyAddress(address) || mode != "socks" && mode != "public-ip" {
		p.outboundPage(w, s, 400, "Select a valid outbound check.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	status, message := 200, ""
	p.mu.Unlock()
	func() {
		defer p.mu.Lock()
		if mode == "socks" {
			elapsed, err := socksHandshake(ctx, address)
			if err != nil {
				status, message = 502, "SOCKS5 negotiation failed."
				return
			}
			message = fmt.Sprintf("SOCKS5 handshake completed in %s.", elapsed.Round(time.Millisecond))
			return
		}
		transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: address}), DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		ip, err := outboundPublicIP(ctx, client, publicIPService)
		if err != nil {
			status, message = 502, "Could not verify the public IP through this outbound."
			return
		}
		message = "Public outbound IP: " + ip.String()
	}()
	cookie, err := r.Cookie("saturn_session")
	if err != nil || p.sessions[cookie.Value] != s || !s.until.After(time.Now()) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !adminAllowed(p.data.AdminNetworks, r.RemoteAddr) {
		http.Error(w, "Connection address is not allowed", 403)
		return
	}
	view := page{View: "outbounds", CSRF: s.csrf, Outbounds: p.data.Outbounds}
	if status >= 400 {
		view.Error = message
	} else {
		view.Message = message
	}
	render(w, status, view)
}
