package handlers

import (
	"testing"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/models"
)

func TestNormalizeFWSettingsMultipleCIDRs(t *testing.T) {
	cidrs, port, err := normalizeFWSettings([]string{"37.9.203.228", "203.0.113.10/32", "37.9.203.228/32"}, "22")
	if err != nil {
		t.Fatal(err)
	}
	if port != "22" {
		t.Fatalf("port=%s", port)
	}
	if len(cidrs) != 2 || cidrs[0] != "37.9.203.228/32" || cidrs[1] != "203.0.113.10/32" {
		t.Fatalf("%v", cidrs)
	}
	if _, _, err := normalizeFWSettings([]string{"not-a-cidr"}, "22"); err == nil {
		t.Fatal("expected invalid cidr error")
	}
}

func TestPlanFirewallImportKeepsManualAndDropsStale(t *testing.T) {
	manual := models.FWRule{
		ID: uuid.New(), Name: "SSH yönetim", Enabled: true, Priority: 10,
		Action: "accept", Direction: "in", Protocol: "tcp",
		SourceKind: "cidr", SourceValue: "37.9.203.228/32",
		DestKind: "any", PortKind: "port", PortValue: "22",
	}
	junk := models.FWRule{
		ID: uuid.New(), Name: "imported-1", Enabled: true, Priority: 20,
		Action: "accept", Direction: "in", Protocol: "any",
		SourceKind: "any", DestKind: "any", PortKind: "any",
		ImportedRaw: "type filter hook input priority filter; policy accept;",
	}
	incoming := []models.FWRule{
		normalizedToRule(models.FWNormalizedRule{
			Action: "accept", Direction: "in", Protocol: "tcp",
			Source: "37.9.203.228/32", Destination: "*", DPort: "22",
			Raw: "ip saddr 37.9.203.228/32 tcp dport 22 accept",
		}, 1),
		normalizedToRule(models.FWNormalizedRule{
			Action: "accept", Direction: "in", Protocol: "tcp",
			Source: "172.16.0.0/12", Destination: "*", DPort: "8092",
			Raw: "ip saddr 172.16.0.0/12 tcp dport 8092 accept",
		}, 2),
	}
	drop, add := planFirewallImport([]models.FWRule{manual, junk}, incoming)
	if len(drop) != 1 || drop[0] != junk.ID {
		t.Fatalf("drop = %v", drop)
	}
	if len(add) != 1 {
		t.Fatalf("add = %#v", add)
	}
	if add[0].SourceValue != "172.16.0.0/12" || add[0].PortValue != "8092" {
		t.Fatalf("added = %#v", add[0])
	}
	if add[0].Priority != 20 {
		t.Fatalf("priority = %d", add[0].Priority)
	}
	for _, id := range drop {
		if id == manual.ID {
			t.Fatal("manual rule was dropped")
		}
	}
}
