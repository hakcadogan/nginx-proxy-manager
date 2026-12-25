package handlers

import (
	"context"
	"os"
	"strings"

	"github.com/nginx-proxy-waf/api/internal/models"
)

const (
	settingFWDefaultsSeeded = "fw_platform_defaults_seeded"
	fwDefaultsSeedVersion   = "v3" // v3: agent rule default source 172.16.0.0/12
	fwProtectedAgentRule    = "nsp-firewall-agent"
)

// isProtectedFWRule — silinemez; API↔agent kopmasın (kaynak CIDR düzenlenebilir).
func isProtectedFWRuleName(name string) bool {
	return strings.TrimSpace(name) == fwProtectedAgentRule
}

// platformFWDefaultRules — NSP compose kenar portları (REQ-OPS-010 / REQ-FW-005).
// docker_publish / input drop sonrası bu accept’ler olmadan kenar ve agent erişimi kapanır.
// 8092: API→host.docker.internal için input accept gerekir; internete publish etmeyin.
func platformFWDefaultRules(panelPort string) []models.FWRule {
	panelPort = strings.TrimSpace(panelPort)
	if panelPort == "" || panelPort == "80" || panelPort == "443" {
		panelPort = "18080"
	}
	return []models.FWRule{
		{
			Name: "nsp-http", Enabled: true, Priority: 10,
			Action: "accept", Direction: "in", Protocol: "tcp",
			SourceKind: "any", DestKind: "any", PortKind: "port", PortValue: "80", SportKind: "any",
			Comment: "NSP default: HTTP (nginx)",
		},
		{
			Name: "nsp-https", Enabled: true, Priority: 20,
			Action: "accept", Direction: "in", Protocol: "tcp",
			SourceKind: "any", DestKind: "any", PortKind: "port", PortValue: "443", SportKind: "any",
			Comment: "NSP default: HTTPS (nginx)",
		},
		{
			Name: "nsp-panel", Enabled: true, Priority: 30,
			Action: "accept", Direction: "in", Protocol: "tcp",
			SourceKind: "any", DestKind: "any", PortKind: "port", PortValue: panelPort, SportKind: "any",
			Comment: "NSP default: panel (web " + panelPort + ")",
		},
		{
			Name: "nsp-api", Enabled: true, Priority: 40,
			Action: "accept", Direction: "in", Protocol: "tcp",
			SourceKind: "any", DestKind: "any", PortKind: "port", PortValue: "8081", SportKind: "any",
			Comment: "NSP default: API (only if host-published)",
		},
		{
			Name: fwProtectedAgentRule, Enabled: true, Priority: 50,
			Action: "accept", Direction: "in", Protocol: "tcp",
			SourceKind: "cidr", SourceValue: "172.16.0.0/12", DestKind: "any", PortKind: "port", PortValue: "8092", SportKind: "any",
			Comment: "Agent (Docker) — protected; edit source CIDR only; do not publish 8092",
		},
	}
}

func panelPortFromEnv() string {
	if v := strings.TrimSpace(os.Getenv("WEB_PORT")); v != "" {
		return v
	}
	return "18080"
}

// planPlatformFWDefaults returns defaults whose names are not already in the list.
func planPlatformFWDefaults(existing []models.FWRule, panelPort string) []models.FWRule {
	have := make(map[string]struct{}, len(existing))
	for _, r := range existing {
		n := strings.TrimSpace(r.Name)
		if n != "" {
			have[n] = struct{}{}
		}
	}
	var add []models.FWRule
	for _, d := range platformFWDefaultRules(panelPort) {
		if _, ok := have[d.Name]; ok {
			continue
		}
		add = append(add, d)
	}
	return add
}

func (h *FirewallHandler) ensurePlatformDefaults(ctx context.Context) int {
	if h == nil || h.Store == nil {
		return 0
	}
	defaults := platformFWDefaultRules(panelPortFromEnv())
	names := make([]string, 0, len(defaults))
	for _, d := range defaults {
		names = append(names, d.Name)
	}
	// Cleanup any duplicates from an earlier Status∥ListRules race.
	_, _ = h.Store.DedupFWRulesByExactName(ctx, names)

	v, _ := h.Store.GetSetting(ctx, settingFWDefaultsSeeded)
	if v == fwDefaultsSeedVersion {
		return 0
	}
	existing, err := h.Store.ListFWRules(ctx)
	if err != nil {
		return 0
	}
	add := planPlatformFWDefaults(existing, panelPortFromEnv())
	n := 0
	for _, r := range add {
		created, err := h.Store.CreateFWRuleIfNameAbsent(ctx, r)
		if err != nil {
			return n
		}
		if created {
			n++
		}
	}
	_ = h.Store.SetSetting(ctx, settingFWDefaultsSeeded, fwDefaultsSeedVersion)
	return n
}

// lockProtectedFWRule keeps agent reachability fields fixed; source CIDR remains editable.
func lockProtectedFWRule(existing, body *models.FWRule) {
	if existing == nil || body == nil || !isProtectedFWRuleName(existing.Name) {
		return
	}
	body.Name = fwProtectedAgentRule
	body.Enabled = true
	body.Action = "accept"
	body.Direction = "in"
	body.Protocol = "tcp"
	body.PortKind = "port"
	body.PortValue = "8092"
	body.PortGroupID = nil
	body.SportKind = "any"
	body.SportValue = ""
	body.SportGroupID = nil
	if body.SourceKind == "" {
		body.SourceKind = "cidr"
	}
	if body.SourceKind == "any" {
		body.SourceValue = ""
		body.SourceGroupID = nil
	}
}
