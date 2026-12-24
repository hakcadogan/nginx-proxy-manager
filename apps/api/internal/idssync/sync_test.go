package idssync

import (
	"testing"
	"time"

	"github.com/nginx-proxy-waf/api/internal/crowdsec"
)

func TestCollapseDecisionsOneRowPerIP(t *testing.T) {
	now := time.Date(2026, 12, 24, 19, 35, 0, 0, time.UTC)
	got := collapseDecisions([]crowdsec.Decision{
		{ID: 1004, Origin: "crowdsec", Type: "ban", Value: "212.180.120.215", Duration: "4h", Scenario: "crowdsecurity/http-path-traversal-probing"},
		{ID: 1003, Origin: "crowdsec", Type: "ban", Value: "212.180.120.215", Duration: "3h", Scenario: "crowdsecurity/http-probing"},
		{ID: 1005, Origin: "crowdsec", Type: "ban", Value: "203.0.113.10", Duration: "1h", Scenario: "crowdsecurity/http-probing"},
		{ID: 9, Origin: "crowdsec", Type: "captcha", Value: "203.0.113.10", Duration: "1h", Scenario: "ignore"},
	}, now)
	if len(got) != 2 {
		t.Fatalf("rows=%d want 2", len(got))
	}
	if got[0].IP != "212.180.120.215" {
		t.Fatalf("ip=%s", got[0].IP)
	}
	if got[0].ExternalID != "1003" {
		t.Fatalf("external_id=%s", got[0].ExternalID)
	}
	wantReason := "crowdsecurity/http-path-traversal-probing, crowdsecurity/http-probing"
	if got[0].Reason != wantReason {
		t.Fatalf("reason=%q", got[0].Reason)
	}
	if got[0].Expires == nil || !got[0].Expires.Equal(now.Add(4*time.Hour)) {
		t.Fatalf("expires=%v", got[0].Expires)
	}
	if len(got[0].Events) != 2 {
		t.Fatalf("events=%d", len(got[0].Events))
	}
}
