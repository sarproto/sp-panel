package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"
)

var hostname = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")

type state struct {
	Outbounds     []outbound
	AdminNetworks []netip.Prefix
	TOTPSecret    string
	TOTPLast      int64
	BackupHours   int
	NextBackup    time.Time
	Audit         []auditEvent
	Tokens        []apiToken
	Login         string
	Salt          []byte
	Hash          []byte
	Inbounds      []inbound
}

type panel struct {
	block          net.Listener
	hostLatest     hostSample
	hostHistory    []hostSample
	hostCounters   hostCounters
	portalSessions map[string]portalSession
	portalAttempts map[string]attempt
	totpPending    totpSetup
	root           string
	mu             sync.Mutex
	dir            string
	binary         string
	data           state
	endpoints      map[string]*endpoint
	sessions       map[string]session
	attempts       map[string]attempt
	usage          map[string]map[string]traffic
	usageDirty     bool
}

func (p *panel) stateRoot() string {
	if p.root != "" {
		return p.root
	}
	return p.dir
}

func random(n int) string {
	bytes := make([]byte, n)
	rand.Read(bytes)
	return hex.EncodeToString(bytes)
}

func atomicWrite(dir string, data state) error {
	return writeJSON(dir, "state.json", data)
}

func writeJSON(dir, name string, data any) error {
	f, err := os.CreateTemp(dir, "."+name+"-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := json.NewEncoder(f).Encode(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}

func (p *panel) build(i inbound, now time.Time) (*endpoint, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	root, err := os.MkdirTemp(p.dir, "endpoint-")
	if err != nil {
		return nil, err
	}
	e := &endpoint{root: root, metrics: listener.Addr().String()}
	if err := p.prepare(root, i, now, e.metrics); err != nil {
		_ = os.RemoveAll(root)
		return nil, err
	}
	for _, c := range i.Clients {
		if c.allowed(now) {
			e.logins = append(e.logins, c.Login)
		}
		if c.allowed(now) && !c.ExpiresAt.IsZero() && (e.expiresAt.IsZero() || c.ExpiresAt.Before(e.expiresAt)) {
			e.expiresAt = c.ExpiresAt
		}
	}
	return e, nil
}

func (p *panel) prepare(root string, i inbound, now time.Time, metrics string) error {
	proxy, ok := p.proxyAddress(i.OutboundID)
	if !ok {
		return errors.New("configured SOCKS5 outbound is unavailable")
	}
	if p.outboundBlocked(i.OutboundID) {
		var err error
		proxy, err = p.blockAddress()
		if err != nil {
			return err
		}
	}
	if err := prepareEndpoint(root, i, now, metrics, proxy); err != nil {
		return err
	}
	certDir := p.certDirectory(i)
	if err := os.Mkdir(certDir, 0700); err == nil {
		if err := certificate(i.tlsName(), certDir); err != nil {
			_ = os.RemoveAll(certDir)
			return err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	for _, name := range []string{"cert.pem", "key.pem"} {
		b, err := os.ReadFile(filepath.Join(certDir, name))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, name), b, 0600); err != nil {
			return err
		}
	}
	return nil
}

func (p *panel) certDirectory(i inbound) string {
	name := "certs-" + i.ID
	if i.CertRevision != "" {
		name += "-" + i.CertRevision
	}
	return filepath.Join(p.dir, name)
}

func (p *panel) apply(index int, next inbound) error {
	return p.applyInbound(index, next, false)
}

func (p *panel) saveInboundMetadata(index int, next inbound) error {
	data := p.data
	data.Inbounds = slices.Clone(data.Inbounds)
	data.Inbounds[index] = next
	data.audit("inbound.client_metadata_updated", next.ID)
	if err := atomicWrite(p.dir, data); err != nil {
		return err
	}
	p.data = data
	return nil
}

func (p *panel) applyInbound(index int, next inbound, remove bool) error {
	var prev inbound
	var old *endpoint
	data := p.data
	action := "inbound.updated"
	if index < 0 {
		action = "inbound.created"
	}
	if remove {
		action = "inbound.deleted"
	}
	data.audit(action, next.ID)
	data.Inbounds = append([]inbound(nil), p.data.Inbounds...)
	if index < 0 {
		data.Inbounds = append(data.Inbounds, next)
	} else {
		prev = data.Inbounds[index]
		old = p.endpoints[prev.ID]
		if remove {
			data.Inbounds = slices.Delete(data.Inbounds, index, index+1)
		} else {
			data.Inbounds[index] = next
		}
	}
	oldRunning := old != nil && old.running()
	if oldRunning {
		p.checkpoint(next.ID, old)
	}
	runtime := p.withQuota(next)
	var candidate *endpoint
	var err error
	now := time.Now()
	if !remove && runtime.active(now) {
		candidate, err = p.build(runtime, now)
		if err != nil {
			return err
		}
	}
	if old != nil {
		old.stop()
	}
	rollback := func(cause error) error {
		if candidate != nil {
			candidate.stop()
			_ = os.RemoveAll(candidate.root)
		}
		if oldRunning && !p.requiresRevocation(prev, old, time.Now()) {
			if err := old.start(p.binary, prev); err != nil {
				return errors.Join(cause, fmt.Errorf("previous Endpoint failed to restart: %w", err))
			}
		}
		return cause
	}
	if candidate != nil {
		if err := candidate.start(p.binary, next); err != nil {
			return rollback(err)
		}
	}
	if err := atomicWrite(p.dir, data); err != nil {
		return rollback(err)
	}
	p.data = data
	if remove || (index >= 0 && prev.CertRevision != next.CertRevision) {
		_ = os.RemoveAll(p.certDirectory(prev))
	}
	if remove {
		delete(p.usage, prev.ID)
		p.usageDirty = true
		p.saveUsage()
	}
	delete(p.endpoints, next.ID)
	if old != nil {
		_ = os.RemoveAll(old.root)
	}
	if candidate != nil {
		p.endpoints[next.ID] = candidate
	}
	return nil
}

func (p *panel) restore() {
	for _, i := range p.data.Inbounds {
		if err := p.start(i, time.Now()); err != nil {
			fmt.Fprintln(os.Stderr, "start Endpoint", i.ID, err)
		}
	}
}

func (p *panel) moveClient(from, to, clientIndex int) error {
	data := p.data
	data.Inbounds = slices.Clone(data.Inbounds)
	ids := [2]int{from, to}
	source, target := &data.Inbounds[from], &data.Inbounds[to]
	data.audit("inbound.client_moved", source.ID+" → "+target.ID)
	c := source.Clients[clientIndex]
	for _, existing := range target.Clients {
		if existing.Login == c.Login {
			return errors.New("destination already uses the client's login")
		}
	}
	source.Clients = slices.Delete(slices.Clone(source.Clients), clientIndex, clientIndex+1)
	target.Clients = append(slices.Clone(target.Clients), c)
	var old, next [2]*endpoint
	var wasRunning [2]bool
	for n, index := range ids {
		id := data.Inbounds[index].ID
		old[n] = p.endpoints[id]
		wasRunning[n] = old[n] != nil && old[n].running()
		if wasRunning[n] {
			p.checkpoint(id, old[n])
		}
	}
	total, hasTotal := p.usage[source.ID][c.Login]
	if hasTotal {
		if p.usage[target.ID] == nil {
			p.usage[target.ID] = make(map[string]traffic)
		}
		p.usage[target.ID][c.Login] = total
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		if hasTotal {
			delete(p.usage[target.ID], c.Login)
			p.usageDirty = true
			p.saveUsage()
		}
		for _, e := range next {
			if e != nil {
				_ = os.RemoveAll(e.root)
			}
		}
	}()
	now := time.Now()
	for n, index := range ids {
		i := p.withQuota(data.Inbounds[index])
		if !i.active(now) {
			continue
		}
		e, err := p.build(i, now)
		if err != nil {
			return err
		}
		next[n] = e
	}
	for _, e := range old {
		if e != nil {
			e.stop()
		}
	}
	rollback := func(cause error) error {
		for _, e := range next {
			if e != nil {
				e.stop()
			}
		}
		for n, index := range ids {
			prev := p.data.Inbounds[index]
			if wasRunning[n] && !p.requiresRevocation(prev, old[n], time.Now()) {
				cause = errors.Join(cause, old[n].start(p.binary, prev))
			}
		}
		return cause
	}
	for n, index := range ids {
		if next[n] != nil {
			if err := next[n].start(p.binary, data.Inbounds[index]); err != nil {
				return rollback(err)
			}
		}
	}
	// Persist destination usage before committing the new owner. Keep the source
	// totals until the ownership change is safely on disk.
	if hasTotal {
		if err := writeJSON(p.dir, "usage.json", p.usage); err != nil {
			return rollback(err)
		}
	}
	if err := atomicWrite(p.dir, data); err != nil {
		return rollback(err)
	}
	p.data = data
	committed = true
	for n, index := range ids {
		id := data.Inbounds[index].ID
		delete(p.endpoints, id)
		if next[n] != nil {
			p.endpoints[id] = next[n]
		}
		if old[n] != nil {
			_ = os.RemoveAll(old[n].root)
		}
	}
	if hasTotal {
		delete(p.usage[source.ID], c.Login)
		p.usageDirty = true
		p.saveUsage()
	}
	return nil
}

func (p *panel) start(i inbound, now time.Time) error {
	i = p.withQuota(i)
	if !i.active(now) {
		return nil
	}
	e, err := p.build(i, now)
	if err != nil {
		return err
	}
	if err := e.start(p.binary, i); err != nil {
		_ = os.RemoveAll(e.root)
		return err
	}
	p.endpoints[i.ID] = e
	return nil
}

func (p *panel) overQuota(id string, c client) bool {
	total := p.usage[id][c.Login]
	return c.QuotaBytes != 0 && (total.Inbound >= c.QuotaBytes || total.Outbound >= c.QuotaBytes-total.Inbound)
}

func (p *panel) withQuota(i inbound) inbound {
	i.Clients = append([]client(nil), i.Clients...)
	for n, c := range i.Clients {
		if p.overQuota(i.ID, c) {
			i.Clients[n].Enabled = false
		}
	}
	return i
}

func (p *panel) requiresRevocation(i inbound, e *endpoint, now time.Time) bool {
	if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
		return true
	}
	for _, c := range i.Clients {
		if p.overQuota(i.ID, c) && slices.Contains(e.logins, c.Login) {
			return true
		}
	}
	return false
}

func (p *panel) revokeExpired(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Revoke all affected instances first even if recreating one of them is slow or fails.
	var affected []inbound
	for _, i := range p.data.Inbounds {
		e := p.endpoints[i.ID]
		if e == nil || !p.requiresRevocation(i, e, now) {
			continue
		}
		p.checkpoint(i.ID, e)
		e.stop()
		_ = os.RemoveAll(e.root)
		delete(p.endpoints, i.ID)
		affected = append(affected, i)
	}
	for _, i := range affected {
		if err := p.start(i, time.Now()); err != nil {
			fmt.Fprintln(os.Stderr, "restart Endpoint after access limit", i.ID, err)
		}
	}
}

func (p *panel) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, e := range p.endpoints {
		p.checkpoint(id, e)
		e.stop()
		_ = os.RemoveAll(e.root)
	}
	if p.block != nil {
		_ = p.block.Close()
		p.block = nil
	}
}

func validHost(value string) bool {
	return net.ParseIP(value) != nil || len(value) <= 253 && hostname.MatchString(value)
}
