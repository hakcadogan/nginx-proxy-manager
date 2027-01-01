package nginxcfg

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/models"
)

func TestNormalizeRateRuleRejectsSecretHeaderAndBadPeriod(t *testing.T) {
	_, err := NormalizeRateRule(models.RateLimitRule{
		Name: "login", PathPrefix: "/login", Characteristic: "header", HeaderName: "Authorization",
		RequestsPerPeriod: 10, PeriodSeconds: 60, DurationSeconds: 30,
	})
	if err == nil {
		t.Fatal("expected authorization rejected")
	}
	_, err = NormalizeRateRule(models.RateLimitRule{
		Name: "login", PathPrefix: "/login", Characteristic: "ip",
		RequestsPerPeriod: 10, PeriodSeconds: 15, DurationSeconds: 30,
	})
	if err == nil {
		t.Fatal("expected bad period rejected")
	}
}

func TestRenderRateRuleMatchAndHeaderKey(t *testing.T) {
	hostID := uuid.New()
	ruleID := uuid.MustParse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	bundle, err := RenderAll(RenderInput{
		TrustedProxies: "10.0.0.0/8",
		Hosts: []models.ProxyHost{{
			ID: hostID, PrimaryDomain: "app.example.com", UpstreamScheme: "http",
			UpstreamHost: "backend.internal", UpstreamPort: 8080, PathPrefix: "/", Enabled: true,
			ListenHTTP: true,
		}},
		RateRules: []models.RateLimitRule{{
			ID: ruleID, Name: "login", Enabled: true, HostID: &hostID,
			PathPrefix: "/login", Methods: []string{"POST"}, Characteristic: "header", HeaderName: "X-Api-Key",
			RequestsPerPeriod: 20, PeriodSeconds: 60, DurationSeconds: 45,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	main := bundle.Main
	for _, want := range []string{
		"map $http_x_api_key $rlh_aaaaaaaabbbb",
		"map $request_method $rlm_aaaaaaaabbbb",
		"POST 1;",
		`map $uri $rlp_aaaaaaaabbbb`,
		`~^/login(/|$)`,
		"limit_req_zone $rlk_aaaaaaaabbbb zone=rlr_aaaaaaaabbbb:10m rate=20r/m;",
	} {
		if !strings.Contains(main, want) {
			t.Fatalf("missing %q in main:\n%s", want, main)
		}
	}
	hostConf := ""
	for _, body := range bundle.ProxyHostFiles {
		hostConf += body
	}
	if !strings.Contains(hostConf, "limit_req zone=rlr_aaaaaaaabbbb burst=20 nodelay;") {
		t.Fatalf("missing rule limit in host conf:\n%s", hostConf)
	}
	if !strings.Contains(hostConf, "add_header Retry-After 45 always;") {
		t.Fatalf("missing duration Retry-After:\n%s", hostConf)
	}
}

func TestRenderRateRuleSkippedWithoutTrustedProxies(t *testing.T) {
	ruleID := uuid.New()
	bundle, err := RenderAll(RenderInput{
		Hosts: []models.ProxyHost{{
			ID: uuid.New(), PrimaryDomain: "app.example.com", UpstreamScheme: "http",
			UpstreamHost: "backend.internal", UpstreamPort: 8080, PathPrefix: "/", Enabled: true,
			ListenHTTP: true,
		}},
		RateRules: []models.RateLimitRule{{
			ID: ruleID, Name: "all", Enabled: true, PathPrefix: "/", Characteristic: "ip",
			RequestsPerPeriod: 10, PeriodSeconds: 10, DurationSeconds: 10,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bundle.Main, "zone=rlr_") {
		t.Fatalf("rules must stay off without trusted proxies:\n%s", bundle.Main)
	}
}

func TestRuleRatePerMinute(t *testing.T) {
	if ruleRatePerMinute(20, 60) != 20 {
		t.Fatal("20/60s")
	}
	if ruleRatePerMinute(10, 10) != 60 {
		t.Fatal("10/10s")
	}
	if ruleRatePerMinute(1, 600) != 1 {
		t.Fatal("floor to 1 r/m")
	}
}
