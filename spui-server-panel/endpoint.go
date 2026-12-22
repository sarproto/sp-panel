package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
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
	Login      string
	Password   string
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
	return client{Name: name, Login: "vpn-" + random(8), Password: random(24), Enabled: true}
}

func (i inbound) address() string {
	return net.JoinHostPort(i.Bind, strconv.Itoa(i.Port))
}

func (i inbound) publicAddress() string {
	return net.JoinHostPort(i.Host, strconv.Itoa(i.Port))
}

func (i inbound) tlsName() string {
	// Spui selects its certificate using SNI, which TLS clients omit for IP literals.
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
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host + " SPUI CA"},
		NotBefore:    now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	leaf := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leaf.DNSNames = []string{host}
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

func prepareEndpoint(root string, i inbound, now time.Time, metrics, proxy string) error {
	var credentials strings.Builder
	// Credentials are generated from hex. TOML never receives arbitrary input here.
	for _, c := range i.Clients {
		if c.allowed(now) {
			fmt.Fprintf(&credentials, "[[client]]\nusername = %q\npassword = %q\n", c.Login, c.Password)
			if c.MaxHTTP2 > 0 {
				fmt.Fprintf(&credentials, "max_http2_conns = %d\n", c.MaxHTTP2)
			}
		}
	}
	config := fmt.Sprintf("listen_address = %q\ncredentials_file = \"credentials.toml\"\nallow_private_network_connections = false\n[listen_protocols.http1]\n[listen_protocols.http2]\n[metrics]\naddress = %q\nper_client_metrics = true\n", i.address(), metrics)
	if proxy != "" {
		config += fmt.Sprintf("[forward_protocol.socks5]\naddress = %q\nextended_auth = false\n", proxy)
	}
	hosts := fmt.Sprintf("[[main_hosts]]\nhostname = %q\ncert_chain_path = \"cert.pem\"\nprivate_key_path = \"key.pem\"\n", i.tlsName())
	for name, data := range map[string]string{"vpn.toml": config, "hosts.toml": hosts, "credentials.toml": credentials.String()} {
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
	cert, err := os.ReadFile(filepath.Join(e.root, "cert.pem"))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		return errors.New("invalid endpoint certificate")
	}
	e.cmd = exec.Command(binary, "vpn.toml", "hosts.toml")
	e.cmd.Dir = e.root
	if err := e.cmd.Start(); err != nil {
		e.cmd = nil
		return err
	}
	e.done = make(chan struct{})
	cmd, done := e.cmd, e.done
	go func() { _ = cmd.Wait(); close(done) }()
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline) && e.running(); {
		if err := probeEndpoint(context.Background(), i, roots); err == nil && e.running() {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.stop()
	return errors.New("Spui Endpoint failed its TLS readiness check")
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
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 200 * time.Millisecond}, Config: &tls.Config{
		ServerName: i.tlsName(), RootCAs: roots, MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2"},
	}}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if conn.(*tls.Conn).ConnectionState().NegotiatedProtocol != "h2" {
		return errors.New("Endpoint did not negotiate HTTP/2")
	}
	return nil
}

func (e *endpoint) link(ctx context.Context, binary string, i inbound, c client) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "vpn.toml", "hosts.toml", "-c", c.Login, "-a", i.publicAddress(), "--format", "deeplink", "--logfile", os.DevNull)
	cmd.Dir = e.root
	data, err := cmd.Output()
	// The native exporter prints a QR-page URL after the actual link.
	line, _, _ := strings.Cut(string(data), "\n")
	link := strings.TrimSpace(line)
	// The pinned upstream endpoint still emits the legacy tt:// scheme; present it as sar://.
	if strings.HasPrefix(link, "tt://") {
		link = "sar://" + strings.TrimPrefix(link, "tt://")
	}
	if err != nil || !strings.HasPrefix(link, "sar://?") || strings.ContainsAny(link, "\r\n ") {
		return "", errors.New("Spui export failed")
	}
	return link, nil
}
