package main

import "time"

type hostSample struct {
	At            time.Time    `json:"at"`
	CPU           *float64     `json:"cpu_percent"`
	RAMUsed       *uint64      `json:"ram_used_bytes"`
	RAMTotal      *uint64      `json:"ram_total_bytes"`
	DiskAvailable *uint64      `json:"disk_available_bytes"`
	DiskTotal     *uint64      `json:"disk_total_bytes"`
	Uptime        *uint64      `json:"uptime_seconds"`
	Network       *trafficRate `json:"network_rate"`
}

type hostCounters struct {
	cpuTotal, cpuIdle uint64
	rx, tx            uint64
	cpuOK, netOK      bool
}

func (p *panel) sampleHost(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	sample, counters := readHost(p.dir)
	sample.At = now.UTC()
	previous := p.hostCounters
	if counters.cpuOK && previous.cpuOK && counters.cpuTotal > previous.cpuTotal && counters.cpuIdle >= previous.cpuIdle {
		total, idle := counters.cpuTotal-previous.cpuTotal, counters.cpuIdle-previous.cpuIdle
		if total >= idle {
			percent := 100 * float64(total-idle) / float64(total)
			sample.CPU = &percent
		}
	}
	elapsed := now.Sub(p.hostLatest.At)
	if elapsed > 0 && elapsed <= time.Minute && counters.netOK && previous.netOK && counters.rx >= previous.rx && counters.tx >= previous.tx {
		sample.Network = &trafficRate{float64(counters.rx-previous.rx) / elapsed.Seconds(), float64(counters.tx-previous.tx) / elapsed.Seconds()}
	}
	p.hostLatest, p.hostCounters = sample, counters
	if len(p.hostHistory) == 0 || now.Sub(p.hostHistory[len(p.hostHistory)-1].At) >= time.Minute-time.Second {
		if len(p.hostHistory) == 1440 {
			copy(p.hostHistory, p.hostHistory[1:])
			p.hostHistory = p.hostHistory[:1439]
		}
		p.hostHistory = append(p.hostHistory, sample)
	}
}
