package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

type inboundDiagnostic struct {
	Name     string
	Address  string
	Process  string
	TLS      string
	Expires  time.Time
	Expiring bool
}

func (p *panel) diagnostics(w http.ResponseWriter, r *http.Request, s session) {
	view := page{View: "diagnostics", CSRF: s.csrf}
	now := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	for _, i := range p.data.Inbounds {
		row := inboundDiagnostic{Name: i.Name, Address: i.address(), Process: "Stopped", TLS: "Not checked"}
		e := p.endpoints[i.ID]
		switch {
		case !i.Enabled:
			row.Process = "Disabled"
		case e != nil && e.running():
			row.Process = "Running"
		case !p.withQuota(i).active(now):
			row.Process = "No eligible clients"
		}
		b, err := os.ReadFile(filepath.Join(p.certDirectory(i), "cert.pem"))
		if err != nil {
			row.TLS = "Certificate unavailable"
		} else if leaf, _ := pem.Decode(b); leaf != nil {
			if cert, err := x509.ParseCertificate(leaf.Bytes); err == nil {
				row.Expires = cert.NotAfter
				row.Expiring = time.Until(cert.NotAfter) < 30*24*time.Hour
			}
			if row.Process == "Running" && ctx.Err() == nil {
				roots := x509.NewCertPool()
				if roots.AppendCertsFromPEM(b) && probeEndpoint(ctx, i, roots) == nil {
					row.TLS = "Verified"
				} else {
					row.TLS = "Verification failed"
				}
			}
		} else {
			row.TLS = "Invalid certificate"
		}
		view.Diagnostics = append(view.Diagnostics, row)
	}
	render(w, 200, view)
}
