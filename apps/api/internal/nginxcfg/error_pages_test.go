package nginxcfg

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/models"
)

func TestErrorPagesSnippet(t *testing.T) {
	s := ErrorPagesSnippet("        ")
	for _, want := range []string{
		"error_page 403 /nsp-error/403.html;",
		"error_page 500 /nsp-error/500.html;",
		"error_page 502 /nsp-error/502.html;",
		"location ^~ /nsp-error/",
		"alias /data/nginx/error_pages/;",
		"internal;",
		"modsecurity off;",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
}

func TestRenderIncludesErrorPages(t *testing.T) {
	id := uuid.New()
	b, err := RenderAll(RenderInput{
		Hosts: []models.ProxyHost{{
			ID: id, PrimaryDomain: "err.example.com",
			UpstreamScheme: "http", UpstreamHost: "example.com", UpstreamPort: 8080,
			PathPrefix: "/", Enabled: true, ListenHTTP: true, ListenHTTPS: false,
			AccessLogEnabled: true, ErrorLogEnabled: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.Main, "error_page 403 /nsp-error/403.html;") {
		t.Fatalf("main missing error_page:\n%s", b.Main)
	}
	// Both HTTP and HTTPS catch-all default_server must serve branded pages (REQ-PROXY-022).
	httpIdx := strings.Index(b.Main, "listen 80 default_server;")
	tlsIdx := strings.Index(b.Main, "listen 443 ssl default_server;")
	if httpIdx < 0 || tlsIdx < 0 {
		t.Fatal("expected both default_server blocks")
	}
	httpBlock := b.Main[httpIdx:tlsIdx]
	tlsBlock := b.Main[tlsIdx:]
	if end := strings.Index(tlsBlock, "\n    # Per-host"); end > 0 {
		tlsBlock = tlsBlock[:end]
	}
	for _, block := range []struct {
		name string
		body string
	}{{"http default", httpBlock}, {"tls default", tlsBlock}} {
		for _, want := range []string{
			"error_page 403 /nsp-error/403.html;",
			"location ^~ /nsp-error/",
			"modsecurity off;",
		} {
			if !strings.Contains(block.body, want) {
				t.Fatalf("%s missing %q in:\n%s", block.name, want, block.body)
			}
		}
	}
	hostConf := b.ProxyHostFiles[id.String()+".conf"]
	if hostConf == "" {
		t.Fatal("missing host conf")
	}
	for _, want := range []string{
		"error_page 403 /nsp-error/403.html;",
		"error_page 500 /nsp-error/500.html;",
		"proxy_intercept_errors on;",
		"alias /data/nginx/error_pages/;",
		"internal;",
		"modsecurity off;",
	} {
		if !strings.Contains(hostConf, want) {
			t.Fatalf("host conf missing %q:\n%s", want, hostConf)
		}
	}
}
