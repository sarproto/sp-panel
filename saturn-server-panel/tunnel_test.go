package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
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
	root := t.TempDir()
	path := filepath.Join(root, "client.toml")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The link is generated for a disposable test credential.
	cmd := exec.CommandContext(ctx, binary, "--setup-wizard", "--mode", "non-interactive", "--deeplink", link, "--settings", path)
	cmd.Dir = root
	if err := cmd.Run(); err != nil {
		t.Fatalf("official client could not import the native link: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	address := "127.0.0.1:" + port
	config, _, ok := strings.Cut(string(b), "[listener.tun]")
	if !ok {
		t.Fatal("expected the official wizard to generate a TUN listener")
	}
	config += fmt.Sprintf("[listener.socks]\naddress = %q\n", address)
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	process := exec.Command(binary, "--config", path)
	process.Dir = root
	var diagnostic bytes.Buffer
	process.Stdout = &diagnostic
	process.Stderr = &diagnostic
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	if reject {
		stopped := make(chan error, 1)
		go func() { stopped <- process.Wait() }()
		select {
		case <-stopped:
			if !strings.Contains(diagnostic.String(), "Authorization Required") {
				t.Fatal("the old client stopped without a native authorization error")
			}
		case <-time.After(3 * time.Second):
			_ = process.Process.Kill()
			<-stopped
			t.Fatal("the old credential was not rejected during startup")
		}
		return nil
	}
	t.Cleanup(func() { _ = process.Process.Kill(); _ = process.Wait() })
	for deadline := time.Now().Add(3 * time.Second); ; {
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			_ = process.Process.Kill()
			err := process.Wait()
			t.Fatalf("official client did not open its SOCKS listener (%v): %s", err, diagnostic.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: address}), DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 2 * time.Second}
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
		if err != nil || response.StatusCode != 200 || string(body) != "saturn integration target" {
			t.Fatalf("tunnel %d did not return the controlled response", index+1)
		}
	}
}
