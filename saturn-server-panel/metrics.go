package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"
)

type clientMetrics struct {
	Login    string `json:"username"`
	Sessions uint64 `json:"sessions"`
	Inbound  uint64 `json:"inbound"`
	Outbound uint64 `json:"outbound"`
}

type serverClientMetrics struct {
	Name     string `json:"name"`
	Sessions uint64 `json:"sessions"`
	Inbound  uint64 `json:"inbound"`
	Outbound uint64 `json:"outbound"`
}

type traffic struct {
	Inbound  uint64 `json:"inbound"`
	Outbound uint64 `json:"outbound"`
}

func (p *panel) loadUsage() error {
	data, err := os.ReadFile(filepath.Join(p.dir, "usage.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(data, &p.usage)
}

func counterDelta(current, previous uint64) uint64 {
	if current < previous {
		return current
	}
	return current - previous
}

func (p *panel) sampleUsage(id string, e *endpoint, rows []clientMetrics) {
	if e.sampled == nil {
		e.sampled = make(map[string]traffic)
	}
	if p.usage == nil {
		p.usage = make(map[string]map[string]traffic)
	}
	if p.usage[id] == nil {
		p.usage[id] = make(map[string]traffic)
	}
	for _, row := range rows {
		if row.Login == "" {
			continue
		}
		previous := e.sampled[row.Login]
		e.sampled[row.Login] = traffic{row.Inbound, row.Outbound}
		in := counterDelta(row.Inbound, previous.Inbound)
		out := counterDelta(row.Outbound, previous.Outbound)
		if in == 0 && out == 0 {
			continue
		}
		total := p.usage[id][row.Login]
		p.usage[id][row.Login] = traffic{total.Inbound + in, total.Outbound + out}
		p.usageDirty = true
	}
}

func (p *panel) saveUsage() {
	if p.usageDirty {
		if err := writeJSON(p.dir, "usage.json", p.usage); err != nil {
			log.Printf("save traffic totals: %v", err)
			return
		}
		p.usageDirty = false
	}
}

func (p *panel) resetUsage(index int, clients []client, ctx context.Context) error {
	i := p.data.Inbounds[index]
	e := p.endpoints[i.ID]
	live := make(map[string]bool)
	if e != nil && e.running() {
		for _, c := range clients {
			if slices.Contains(e.logins, c.Login) {
				live[c.Login] = false
			}
		}
	}
	if len(live) > 0 {
		// Use the same native snapshot as the baseline for all selected clients.
		rows, err := e.readMetrics(ctx)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if _, ok := live[row.Login]; ok {
				live[row.Login] = true
			}
		}
		for _, found := range live {
			if !found {
				return errors.New("client statistics unavailable")
			}
		}
		p.sampleUsage(i.ID, e, rows)
	}
	if p.usage == nil {
		p.usage = make(map[string]map[string]traffic)
	}
	if p.usage[i.ID] == nil {
		p.usage[i.ID] = make(map[string]traffic)
	}
	totals := p.usage[i.ID]
	previous := make(map[string]traffic)
	restart := false
	now := time.Now()
	for _, c := range clients {
		if total, ok := totals[c.Login]; ok {
			previous[c.Login] = total
		}
		restart = restart || (p.overQuota(i.ID, c) && !live[c.Login] && i.Enabled && c.allowed(now))
		totals[c.Login] = traffic{}
	}
	restore := func() {
		for _, c := range clients {
			total := totals[c.Login]
			if old, ok := previous[c.Login]; ok {
				totals[c.Login] = traffic{old.Inbound + total.Inbound, old.Outbound + total.Outbound}
			} else if total == (traffic{}) {
				delete(totals, c.Login)
			}
		}
	}
	if err := writeJSON(p.dir, "usage.json", p.usage); err != nil {
		restore()
		return err
	}
	p.usageDirty = false
	if restart {
		if err := p.apply(index, i); err != nil {
			restore()
			p.usageDirty = true
			return errors.Join(err, writeJSON(p.dir, "usage.json", p.usage))
		}
	}
	p.recordAudit("inbound.client_traffic_reset", i.ID)
	return nil
}

func (p *panel) checkpoint(id string, e *endpoint) {
	if e.running() {
		if rows, err := e.readMetrics(context.Background()); err == nil {
			p.sampleUsage(id, e, rows)
		}
	}
	p.saveUsage()
}

func (p *panel) collectUsage(ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Bound the time spent reading listeners while holding the state lock.
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	p.sampleRunningUsage(ctx)
	p.saveUsage()
}

func (p *panel) sampleRunningUsage(ctx context.Context) {
	for id, e := range p.endpoints {
		if ctx.Err() != nil {
			break
		}
		if e.running() {
			if rows, err := e.readMetrics(ctx); err == nil {
				p.sampleUsage(id, e, rows)
				e.measureSpeed(time.Now(), rows)
			}
		}
	}
}

var metricsHTTP = &http.Client{
	Timeout:       time.Second,
	Transport:     &http.Transport{DisableKeepAlives: true},
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
}

func (e *endpoint) readMetrics(ctx context.Context) ([]clientMetrics, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+e.metrics+"/clients", nil)
	if err != nil {
		return nil, err
	}
	response, err := metricsHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("native metrics unavailable")
	}
	// Whitelist counters and the credential identifier. Ignore the upstream IP field.
	var raw []serverClientMetrics
	decoder := json.NewDecoder(io.LimitReader(response.Body, 2<<20))
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	counters := make([]clientMetrics, 0, len(raw))
	for _, r := range raw {
		counters = append(counters, clientMetrics{
			Login:    r.Name,
			Sessions: r.Sessions,
			Inbound:  r.Inbound,
			Outbound: r.Outbound,
		})
	}
	return counters, nil
}

type usageSummary struct {
	Login    string       `json:"username"`
	Sessions *uint64      `json:"sessions"`
	Rate     *trafficRate `json:"rate"`
	traffic
}

type trafficRate struct {
	Inbound  float64 `json:"inbound_bytes_per_second"`
	Outbound float64 `json:"outbound_bytes_per_second"`
}

const rateMinWindow = 5 * time.Second
const rateMaxWindow = 30 * time.Second

func (e *endpoint) measureSpeed(now time.Time, rows []clientMetrics) {
	elapsed := now.Sub(e.speedAt)
	if elapsed < rateMinWindow {
		return
	}
	base := make(map[string]traffic, len(rows))
	rates := make(map[string]trafficRate)
	for _, row := range rows {
		if row.Login == "" {
			continue
		}
		base[row.Login] = traffic{row.Inbound, row.Outbound}
		if previous, ok := e.speedBase[row.Login]; ok && elapsed <= rateMaxWindow &&
			row.Inbound >= previous.Inbound && row.Outbound >= previous.Outbound {
			rates[row.Login] = trafficRate{float64(row.Inbound-previous.Inbound) / elapsed.Seconds(),
				float64(row.Outbound-previous.Outbound) / elapsed.Seconds()}
		}
	}
	e.speedAt, e.speedBase, e.speeds = now, base, rates
}

func (p *panel) usageSummaries(ctx context.Context, i inbound) []usageSummary {
	return p.collectUsageSummaries(ctx, i, true)
}

func (p *panel) usageSummariesReadOnly(ctx context.Context, i inbound) []usageSummary {
	return p.collectUsageSummaries(ctx, i, false)
}

func (p *panel) collectUsageSummaries(ctx context.Context, i inbound, persist bool) []usageSummary {
	id := i.ID
	var live []clientMetrics
	e := p.endpoints[id]
	if e != nil && e.running() {
		if rows, err := e.readMetrics(ctx); err == nil {
			live = rows
			if persist {
				p.sampleUsage(id, e, rows)
				p.saveUsage()
			}
		}
	}
	data := make([]usageSummary, 0, len(live))
	sessions := make(map[string]uint64, len(live))
	for _, row := range live {
		sessions[row.Login] = row.Sessions
	}
	for _, c := range i.Clients {
		total, recorded := p.usage[id][c.Login]
		active, measured := sessions[c.Login]
		if measured {
			var speed *trafficRate
			if rate, ok := e.speeds[c.Login]; ok && time.Since(e.speedAt) <= rateMaxWindow {
				speed = &rate
			}
			data = append(data, usageSummary{c.Login, &active, speed, total})
		} else if recorded {
			data = append(data, usageSummary{c.Login, nil, nil, total})
		}
	}
	return data
}

func (p *panel) inboundMetrics(w http.ResponseWriter, r *http.Request) {
	var data []usageSummary
	for _, i := range p.data.Inbounds {
		if i.ID == r.URL.Query().Get("id") {
			data = p.usageSummaries(r.Context(), i)
			break
		}
	}
	if len(data) == 0 {
		http.Error(w, "Inbound statistics unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(data)
}
