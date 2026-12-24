package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPublicIPResponse(t *testing.T) {
	for _, sample := range []struct {
		body  string
		valid bool
	}{
		{"2606:4700::1111\n", true},
		{"1.1.1.1", true},
		{"127.0.0.1", false},
		{"192.168.0.1", false},
		{"not an ip", false},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, sample.body)
		}))
		ip, err := outboundPublicIP(context.Background(), server.Client(), server.URL)
		server.Close()
		if sample.valid != (err == nil && ip.IsValid()) {
			t.Fatalf("unexpected verdict for %q", sample.body)
		}
	}
}
