package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func startTunnelClient(t *testing.T, binary, link string) *http.Client {
	t.Helper()
	return launchTunnelClient(t, binary, link, false)
}

func launchTunnelClient(t *testing.T, binary, link string, reject bool) *http.Client {
	t.Helper()
	port := freePort(t)
	address := "127.0.0.1:" + port
	process := exec.Command(binary, "--uri", link, "--listen", address, "--events", "json")
	var diagnostic bytes.Buffer
	process.Stdout = &diagnostic
	process.Stderr = &diagnostic
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	if reject {
		t.Cleanup(func() { _ = process.Process.Kill(); _ = process.Wait() })
		time.Sleep(300 * time.Millisecond)
		transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: address}), DisableKeepAlives: true}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 2 * time.Second}
	}
	t.Cleanup(func() { _ = process.Process.Kill(); _ = process.Wait() })
	for deadline := time.Now().Add(4 * time.Second); ; {
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			_ = process.Process.Kill()
			err := process.Wait()
			t.Fatalf("saturn-client did not open its SOCKS listener (%v): %s", err, diagnostic.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: address}), DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 3 * time.Second}
}

func verifyTraffic(t *testing.T, first, second *http.Client, target string, firstAllowed bool) {
	t.Helper()
	for index, client := range []*http.Client{first, second} {
		response, err := client.Get(target)
		if index == 0 && !firstAllowed {
			if err == nil {
				response.Body.Close()
				t.Fatal("revoked client still transferred traffic")
			}
			continue
		}
		if err != nil {
			t.Fatalf("tunnel %d request failed: %v", index+1, err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != 200 || !strings.Contains(string(body), "saturn integration target") {
			t.Fatalf("tunnel %d did not return the controlled response: %q (%v)", index+1, string(body), err)
		}
	}
	_ = fmt.Sprintf("")
}
