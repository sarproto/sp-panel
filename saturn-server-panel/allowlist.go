package main

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

func adminAllowed(prefixes []netip.Prefix, remote string) bool {
	if len(prefixes) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.WithZone("").Unmap()
	return slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(ip) })
}

func (p *panel) editAllowlist(w http.ResponseWriter, r *http.Request, s session) {
	view := page{View: "allowlist", CSRF: s.csrf}
	var lines []string
	for _, prefix := range p.data.AdminNetworks {
		lines = append(lines, prefix.String())
	}
	view.Allowlist = strings.Join(lines, "\n")
	if r.Method == "GET" {
		render(w, 200, view)
		return
	}
	view.Allowlist = r.PostForm.Get("networks")
	var next []netip.Prefix
	for _, value := range strings.Fields(view.Allowlist) {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			if ip, e := netip.ParseAddr(value); e == nil && ip.Zone() == "" {
				ip = ip.Unmap()
				prefix = netip.PrefixFrom(ip, ip.BitLen())
				err = nil
			}
		}
		if err != nil || prefix.Addr().Is4In6() || len(next) >= 64 {
			view.Error = "Enter up to 64 valid IP addresses or CIDR networks."
			render(w, 400, view)
			return
		}
		prefix = prefix.Masked()
		if !slices.Contains(next, prefix) {
			next = append(next, prefix)
		}
	}
	if !adminAllowed(next, r.RemoteAddr) {
		view.Error = "The list must include your current connection address."
		render(w, 400, view)
		return
	}
	data := p.data
	data.AdminNetworks = next
	data.audit("admin.allowlist_updated", "")
	if err := atomicWrite(p.dir, data); err != nil {
		view.Error = "Could not save the IP allowlist."
		render(w, 409, view)
		return
	}
	p.data = data
	http.Redirect(w, r, "/settings/allowlist", http.StatusSeeOther)
}
