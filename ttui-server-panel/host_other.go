//go:build !linux

package main

func readHost(string) (hostSample, hostCounters) { return hostSample{}, hostCounters{} }
