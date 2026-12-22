package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

func readHost(dir string) (hostSample, hostCounters) {
	var sample hostSample
	var counters hostCounters
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		line, _, _ := strings.Cut(string(b), "\n")
		fields := strings.Fields(line)
		if len(fields) >= 9 && fields[0] == "cpu" {
			counters.cpuOK = true
			for n, value := range fields[1:9] {
				v, err := strconv.ParseUint(value, 10, 64)
				if err != nil {
					counters.cpuOK = false
					break
				}
				counters.cpuTotal += v
				if n == 3 || n == 4 {
					counters.cpuIdle += v
				}
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, available uint64
		var availableOK bool
		for line := range strings.SplitSeq(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 3 || f[2] != "kB" {
				continue
			}
			switch f[0] {
			case "MemTotal:":
				total, _ = strconv.ParseUint(f[1], 10, 64)
			case "MemAvailable:":
				var err error
				available, err = strconv.ParseUint(f[1], 10, 64)
				availableOK = err == nil
			}
		}
		if total > 0 && availableOK && available <= total {
			used, bytes := (total-available)*1024, total*1024
			sample.RAMUsed, sample.RAMTotal = &used, &bytes
		}
	}
	if b, err := os.ReadFile("/proc/net/dev"); err == nil {
		valid := true
		for line := range strings.SplitSeq(string(b), "\n") {
			name, rest, ok := strings.Cut(line, ":")
			if !ok || strings.TrimSpace(name) == "lo" {
				continue
			}
			fields := strings.Fields(rest)
			if len(fields) != 16 {
				valid = false
				break
			}
			rx, rxErr := strconv.ParseUint(fields[0], 10, 64)
			tx, txErr := strconv.ParseUint(fields[8], 10, 64)
			if rxErr != nil || txErr != nil {
				valid = false
				break
			}
			counters.rx += rx
			counters.tx += tx
		}
		counters.netOK = valid
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(b)); len(fields) > 0 {
			if seconds, err := strconv.ParseFloat(fields[0], 64); err == nil && seconds >= 0 {
				uptime := uint64(seconds)
				sample.Uptime = &uptime
			}
		}
	}
	var disk syscall.Statfs_t
	if err := syscall.Statfs(dir, &disk); err == nil {
		total, free := disk.Blocks*uint64(disk.Bsize), disk.Bavail*uint64(disk.Bsize)
		sample.DiskTotal, sample.DiskAvailable = &total, &free
	}
	return sample, counters
}
