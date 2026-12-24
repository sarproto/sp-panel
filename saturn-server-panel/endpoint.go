package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type inbound struct {
	OutboundID   string
	CertRevision string
	ID           string
	Name         string
	Bind         string
	Host         string
	Port         int
	Enabled      bool
	Clients      []client
}

type client struct {
	Tags       []string
	MaxHTTP2   uint32
	QuotaBytes uint64
	Name       string
	Login      string // Ed25519 device public key (64 hex)
	Password   string // Ed25519 device private seed (64 hex)
	Enabled    bool
	ExpiresAt  time.Time
}

type endpoint struct {
	root      string
	cmd       *exec.Cmd
	done      chan struct{}
	expiresAt time.Time
	metrics   string
	sampled   map[string]traffic
	speedAt   time.Time
	speedBase map[string]traffic
	speeds    map[string]trafficRate
	logins    []string
}

func newClient(name string) client {
	return client{
		Name:     name,
		Login:    "vpn-" + random(8),
		Password: random(24),
		Enabled:  true,
	}
}

func (i inbound) address() string {
	return net.JoinHostPort(i.Bind, strconv.Itoa(i.Port))
}

func (i inbound) publicAddress() string {
	return net.JoinHostPort(i.Host, strconv.Itoa(i.Port))
}

func (i inbound) tlsName() string {
	if net.ParseIP(i.Host) != nil {
		return "vpn-" + i.ID + ".invalid"
	}
	return i.Host
}

func (c client) allowed(now time.Time) bool {
	return c.Enabled && (c.ExpiresAt.IsZero() || now.Before(c.ExpiresAt))
}

func (i inbound) active(now time.Time) bool {
	for _, c := range i.Clients {
		if i.Enabled && c.allowed(now) {
			return true
		}
	}
	return false
}

func certificate(host, root string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host + " Saturn CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	leaf := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	if err = os.WriteFile(filepath.Join(root, "cert.pem"), chain, 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600)
}

func leafCertPinHex(root string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(root, "cert.pem"))
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return "", errors.New("invalid cert.pem")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

func deviceSeedBytes(c client) []byte {
	if b, err := hex.DecodeString(c.Password); err == nil && len(b) == ed25519.SeedSize {
		return b
	}
	seed := sha256.Sum256([]byte("saturn-device:" + c.Login + ":" + c.Password))
	return seed[:]
}

func ensureValidDevicePub(c client) string {
	// Always derive the device public key from the client's seed/secret so key rotation
	// immediately invalidates old keys and authorizes the new keypair.
	pk := ed25519.NewKeyFromSeed(deviceSeedBytes(c)).Public().(ed25519.PublicKey)
	return hex.EncodeToString(pk)
}

func prepareEndpoint(root string, i inbound, now time.Time, metrics, proxy string) error {
	var devices strings.Builder
	for _, c := range i.Clients {
		if c.allowed(now) {
			pub := ensureValidDevicePub(c)
			fmt.Fprintf(&devices, "[[devices]]\nname = %q\npublic_key = %q\nenabled = true\n", c.Login, pub)
			if c.MaxHTTP2 > 0 {
				fmt.Fprintf(&devices, "max_sessions = %d\n", c.MaxHTTP2)
			}
			if !c.ExpiresAt.IsZero() {
				fmt.Fprintf(&devices, "expires_at_ms = %d\n", c.ExpiresAt.UnixMilli())
			}
		}
	}
	var cfg strings.Builder
	fmt.Fprintf(&cfg, "listen_udp = %q\nlisten_tcp = %q\nstealth = true\ndevices_file = \"devices.toml\"\n", i.address(), i.address())
	fmt.Fprintf(&cfg, "[tls]\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"\nsni = %q\n", i.tlsName())
	fmt.Fprintf(&cfg, "[egress]\nallow_private = true\n")
	if proxy != "" {
		fmt.Fprintf(&cfg, "socks5_upstream = %q\n", proxy)
	}
	fmt.Fprintf(&cfg, "[metrics]\nlisten = %q\n", metrics)

	for name, data := range map[string]string{
		"server.toml":  cfg.String(),
		"devices.toml": devices.String(),
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			return err
		}
	}
	return nil
}

func (e *endpoint) running() bool {
	if e.cmd == nil {
		return false
	}
	select {
	case <-e.done:
		return false
	default:
		return true
	}
}

func (e *endpoint) stop() {
	if e.running() {
		_ = e.cmd.Process.Kill()
		<-e.done
	}
}

func (e *endpoint) start(binary string, i inbound) error {
	e.sampled = nil
	e.speedAt = time.Time{}
	e.speedBase = nil
	e.speeds = nil
	e.cmd = exec.Command(binary, "--config", "server.toml")
	e.cmd.Dir = e.root
	if err := e.cmd.Start(); err != nil {
		e.cmd = nil
		return err
	}
	e.done = make(chan struct{})
	cmd, done := e.cmd, e.done
	go func() { _ = cmd.Wait(); close(done) }()
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline) && e.running(); {
		if err := probeEndpointHealth(context.Background(), e.metrics); err == nil && e.running() {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.stop()
	return errors.New("saturn-server failed its health readiness check")
}

func probeEndpoint(ctx context.Context, i inbound, roots *x509.CertPool) error {
	bind := i.Bind
	if bind == "0.0.0.0" {
		bind = "127.0.0.1"
	}
	if bind == "::" {
		bind = "::1"
	}
	addr := net.JoinHostPort(bind, strconv.Itoa(i.Port))
	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 300 * time.Millisecond},
		Config: &tls.Config{
			ServerName: i.tlsName(),
			RootCAs:    roots,
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"h2"},
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if conn.(*tls.Conn).ConnectionState().NegotiatedProtocol != "h2" {
		return errors.New("saturn-server did not negotiate HTTP/2 ALPN")
	}
	return nil
}

func probeEndpointHealth(ctx context.Context, metrics string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+metrics+"/health", nil)
	if err != nil {
		return err
	}
	resp, err := metricsHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("saturn-server health check returned non-200")
	}
	return nil
}

func (e *endpoint) link(ctx context.Context, _ string, i inbound, c client) (string, error) {
	pin, err := leafCertPinHex(e.root)
	if err != nil {
		return "", err
	}
	devKey := hex.EncodeToString(deviceSeedBytes(c))
	q := url.Values{}
	q.Set("addr", i.publicAddress())
	q.Set("sni", i.tlsName())
	q.Set("pin", pin)
	q.Set("key", strings.ToLower(devKey))
	q.Set("transport", "auto")
	q.Set("stealth", "1")
	q.Set("pad", "1")
	name := strings.TrimSpace(c.Name)
	if name == "" {
		name = i.Name
	}
	link := "saturn://v1?" + q.Encode()
	if name != "" {
		link += "#" + url.PathEscape(name)
	}
	return link, nil
}
