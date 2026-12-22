package main

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

type outbound struct {
	ID, Name, Address string
	Disabled          bool
}

func validProxyAddress(address string) bool {
	target, err := netip.ParseAddrPort(address)
	return err == nil && target.Port() != 0 && target.Addr().Zone() == "" &&
		!target.Addr().IsUnspecified() && !target.Addr().IsMulticast()
}

func (p *panel) outboundPage(w http.ResponseWriter, s session, status int, message string) {
	render(w, status, page{View: "outbounds", CSRF: s.csrf, Outbounds: p.data.Outbounds, Error: message})
}

func (p *panel) editOutbound(w http.ResponseWriter, r *http.Request, s session) {
	data := p.data
	data.Outbounds = slices.Clone(data.Outbounds)
	switch r.URL.Path {
	case "/outbounds":
		name := strings.TrimSpace(r.PostForm.Get("name"))
		address := strings.TrimSpace(r.PostForm.Get("address"))
		if len(name) == 0 || len(name) > 80 || !validProxyAddress(address) {
			p.outboundPage(w, s, 400, "Enter a name and an IP address with a SOCKS5 port.")
			return
		}
		proxy := outbound{ID: random(12), Name: name, Address: address}
		data.Outbounds = append(data.Outbounds, proxy)
		data.audit("outbound.created", proxy.ID)
	case "/outbounds/edit":
		id := r.PostForm.Get("id")
		index := slices.IndexFunc(data.Outbounds, func(o outbound) bool { return o.ID == id })
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		before := data.Outbounds[index]
		next := before
		next.Name = strings.TrimSpace(r.PostForm.Get("name"))
		next.Address = strings.TrimSpace(r.PostForm.Get("address"))
		next.Disabled = r.PostForm.Get("disabled") == "yes"
		if len(next.Name) == 0 || len(next.Name) > 80 || !validProxyAddress(next.Address) {
			p.outboundPage(w, s, 400, "Enter a name and an IP address with a SOCKS5 port.")
			return
		}
		data.Outbounds[index] = next
		data.audit("outbound.updated", id)
		if next.Address != before.Address || next.Disabled != before.Disabled {
			if err := p.replaceOutbound(data, id); err != nil {
				p.outboundPage(w, s, 409, "Could not apply the outbound change.")
				return
			}
			http.Redirect(w, r, "/outbounds", http.StatusSeeOther)
			return
		}
	case "/outbounds/delete":
		id := r.PostForm.Get("id")
		if slices.ContainsFunc(data.Inbounds, func(i inbound) bool { return i.OutboundID == id && id != "" }) {
			p.outboundPage(w, s, 409, "Change the route on each associated Inbound before deleting this outbound.")
			return
		}
		index := slices.IndexFunc(data.Outbounds, func(o outbound) bool { return o.ID == id })
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		data.Outbounds = slices.Delete(data.Outbounds, index, index+1)
		data.audit("outbound.deleted", id)
	}
	if err := atomicWrite(p.dir, data); err != nil {
		p.outboundPage(w, s, 409, "Could not save the outbound.")
		return
	}
	p.data = data
	http.Redirect(w, r, "/outbounds", http.StatusSeeOther)
}

func (p *panel) outboundBlocked(id string) bool {
	return id == blockOutboundID || slices.ContainsFunc(p.data.Outbounds, func(o outbound) bool {
		return o.ID == id && o.Disabled
	})
}

func (p *panel) replaceOutbound(data state, id string) error {
	type change struct {
		inbound    inbound
		old, next  *endpoint
		wasRunning bool
	}
	staged := &panel{dir: p.dir, data: data, block: p.block, usage: p.usage}
	var changes []change
	defer func() { p.block = staged.block }()
	discard := func() {
		for _, c := range changes {
			if c.next != nil {
				c.next.stop()
				_ = os.RemoveAll(c.next.root)
			}
		}
	}
	for _, i := range p.data.Inbounds {
		if i.OutboundID != id {
			continue
		}
		old := p.endpoints[i.ID]
		running := old != nil && old.running()
		if running {
			p.checkpoint(i.ID, old)
		}
		changes = append(changes, change{inbound: i, old: old, wasRunning: running})
	}
	staged.usage = p.usage
	for n, c := range changes {
		now := time.Now()
		runtime := staged.withQuota(c.inbound)
		if !runtime.active(now) {
			continue
		}
		next, err := staged.build(runtime, now)
		if err != nil {
			discard()
			return err
		}
		changes[n].next = next
	}
	for _, c := range changes {
		if c.old != nil {
			c.old.stop()
		}
	}
	rollback := func(err error) error {
		discard()
		for _, c := range changes {
			if c.wasRunning && !p.requiresRevocation(c.inbound, c.old, time.Now()) {
				err = errors.Join(err, c.old.start(p.binary, c.inbound))
			}
		}
		return err
	}
	for _, c := range changes {
		if c.next != nil {
			if err := c.next.start(p.binary, c.inbound); err != nil {
				return rollback(err)
			}
		}
	}
	if err := atomicWrite(p.dir, data); err != nil {
		return rollback(err)
	}
	p.data = data
	for _, c := range changes {
		delete(p.endpoints, c.inbound.ID)
		if c.next != nil {
			p.endpoints[c.inbound.ID] = c.next
		}
		if c.old != nil {
			_ = os.RemoveAll(c.old.root)
		}
	}
	return nil
}

func (p *panel) proxyAddress(id string) (string, bool) {
	if id == "" || id == blockOutboundID {
		return "", true
	}
	for _, o := range p.data.Outbounds {
		if o.ID == id && validProxyAddress(o.Address) {
			host, port, _ := net.SplitHostPort(o.Address)
			return net.JoinHostPort(host, port), true
		}
	}
	return "", false
}
