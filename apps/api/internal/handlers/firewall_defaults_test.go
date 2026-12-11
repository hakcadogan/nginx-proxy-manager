package handlers

import (
	"testing"

	"github.com/nginx-proxy-waf/api/internal/models"
)

func TestPlatformFWDefaultRules(t *testing.T) {
	rules := platformFWDefaultRules("18080")
	if len(rules) != 5 {
		t.Fatalf("got %d", len(rules))
	}
	want := []struct{ name, port string }{
		{"nsp-http", "80"},
		{"nsp-https", "443"},
		{"nsp-panel", "18080"},
		{"nsp-api", "8081"},
		{"nsp-firewall-agent", "8092"},
	}
	for i, w := range want {
		if rules[i].Name != w.name || rules[i].PortValue != w.port || rules[i].Action != "accept" || rules[i].Direction != "in" {
			t.Fatalf("%d: %+v want %s/%s", i, rules[i], w.name, w.port)
		}
	}
	agent := rules[4]
	if agent.SourceKind != "cidr" || agent.SourceValue != "172.16.0.0/12" {
		t.Fatalf("agent default source: %+v", agent)
	}
	if !isProtectedFWRuleName(agent.Name) {
		t.Fatal("agent rule must be protected")
	}
	if platformFWDefaultRules("80")[2].PortValue != "18080" {
		t.Fatal("panel must not collide with 80")
	}
	if platformFWDefaultRules(" 9090 ")[2].PortValue != "9090" {
		t.Fatal("custom WEB_PORT")
	}
}

func TestLockProtectedFWRule(t *testing.T) {
	existing := models.FWRule{Name: fwProtectedAgentRule, Enabled: true}
	body := models.FWRule{
		Name: "hacked", Enabled: false, Action: "drop", Direction: "out", Protocol: "udp",
		SourceKind: "cidr", SourceValue: "10.0.0.0/8", PortKind: "port", PortValue: "1",
	}
	lockProtectedFWRule(&existing, &body)
	if body.Name != fwProtectedAgentRule || !body.Enabled || body.Action != "accept" || body.Direction != "in" || body.Protocol != "tcp" || body.PortValue != "8092" {
		t.Fatalf("locked fields broken: %+v", body)
	}
	if body.SourceValue != "10.0.0.0/8" {
		t.Fatalf("source must stay editable: %+v", body)
	}
}

func TestPlanPlatformFWDefaultsSkipsExistingNames(t *testing.T) {
	existing := []models.FWRule{
		{Name: "nsp-http"},
		{Name: "custom-ssh"},
	}
	add := planPlatformFWDefaults(existing, "18080")
	if len(add) != 4 {
		t.Fatalf("got %d: %#v", len(add), add)
	}
	for _, r := range add {
		if r.Name == "nsp-http" {
			t.Fatal("should not re-add nsp-http")
		}
	}
	add = planPlatformFWDefaults(nil, "18080")
	if len(add) != 5 {
		t.Fatalf("empty list should seed all, got %d", len(add))
	}
}
