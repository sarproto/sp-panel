package main

import (
	"testing"
	"time"
)

func TestLinuxHostSample(t *testing.T) {
	p := &panel{dir: t.TempDir()}
	now := time.Now()
	p.sampleHost(now)
	first := p.hostLatest
	if first.RAMUsed == nil || first.RAMTotal == nil || *first.RAMUsed > *first.RAMTotal ||
		first.DiskTotal == nil || first.DiskAvailable == nil || *first.DiskAvailable > *first.DiskTotal ||
		first.Uptime == nil || !p.hostCounters.cpuOK || !p.hostCounters.netOK {
		t.Fatal("Linux host data did not provide usable counters")
	}
	if first.CPU != nil || first.Network != nil {
		t.Fatal("first snapshot invented rates")
	}
	time.Sleep(100 * time.Millisecond)
	p.sampleHost(now.Add(10 * time.Second))
	if p.hostLatest.CPU == nil || *p.hostLatest.CPU < 0 || *p.hostLatest.CPU > 100 ||
		p.hostLatest.Network == nil || len(p.hostHistory) != 1 {
		t.Fatal("second snapshot did not calculate rates")
	}
	p.sampleHost(now.Add(time.Minute))
	if len(p.hostHistory) != 2 {
		t.Fatal("minute sample did not extend history")
	}
}
