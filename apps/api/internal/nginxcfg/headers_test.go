package nginxcfg

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/models"
)

func TestSecurityHeadersBlock(t *testing.T) {
	base := models.ProxyHost{
		ForceHTTPS:  true,
		ListenHTTPS: true,
		HSTSMaxAge:  15552000,
	}
	if SecurityHeadersBlock(base, false) != "" {
		t.Fatal("no TLS → empty")
	}
	off := base
	off.HSTSMaxAge = 0
	if SecurityHeadersBlock(off, true) != "" {
		t.Fatal("max-age 0 → empty")
	}
	out := SecurityHeadersBlock(base, true)
	if !strings.Contains(out, `Strict-Transport-Security "max-age=15552000"`) {
		t.Fatal(out)
	}

	full := base
	full.HSTSIncludeSubdomains = true
	full.HSTSPreload = true
	full.Nosniff = true
	out = SecurityHeadersBlock(full, true)
	if !strings.Contains(out, "includeSubDomains") || !strings.Contains(out, "preload") {
		t.Fatal(out)
	}
	if !strings.Contains(out, "X-Content-Type-Options nosniff") {
		t.Fatal(out)
	}

	noRedirect := base
	noRedirect.ForceHTTPS = false
	noRedirect.Nosniff = true
	if SecurityHeadersBlock(noRedirect, true) != "" {
		t.Fatal("force_https required")
	}
}

func TestSecurityHeadersRender(t *testing.T) {
	certID := uuid.New()
	h := models.ProxyHost{
		ID: uuid.New(), PrimaryDomain: "headers.example.com",
		UpstreamScheme: "http", UpstreamHost: "example.com", UpstreamPort: 80,
		PathPrefix: "/", Enabled: true,
		ForceHTTPS: true, ListenHTTP: true, ListenHTTPS: true,
		CertificateID: &certID,
		HSTSMaxAge: 31536000, HSTSIncludeSubdomains: true, Nosniff: true,
		Aliases: []string{}, CustomHeaders: nil, Locations: nil,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	out, _, err := Render(RenderInput{
		Hosts: []models.ProxyHost{h},
		Certs: map[string]TLSPaths{
			certID.String(): {CertPath: "/certs/a.crt", KeyPath: "/certs/a.key"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Strict-Transport-Security") {
		t.Fatal("HSTS missing from render")
	}
	if !strings.Contains(out, "X-Content-Type-Options nosniff") {
		t.Fatal("nosniff missing")
	}
	if !strings.Contains(out, "limit_req_status 429") {
		t.Fatal("429 status missing")
	}
}
