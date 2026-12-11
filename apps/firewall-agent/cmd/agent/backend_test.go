package main

import "testing"

func TestValidateManagementGuard(t *testing.T) {
	req := applyReq{
		ManagementCIDRs:   []string{"203.0.113.10/32"},
		ManagementSSHPort: "22",
		Rules: []rule{
			{Action: "drop", Direction: "in", Protocol: "tcp", Source: "*", Destination: "*", DPort: "*"},
		},
	}
	if err := validateRules(req); err == nil {
		t.Fatal("expected lockout error")
	}
	req.Rules = append([]rule{{
		Action: "accept", Direction: "in", Protocol: "tcp",
		Source: "203.0.113.10/32", Destination: "*", DPort: "22",
	}}, req.Rules...)
	if err := validateRules(req); err != nil {
		t.Fatal(err)
	}
}

func TestStopNSPNftablesNoopSafe(t *testing.T) {
	// Deleting a missing table must not error (stop is idempotent).
	if err := stopNSP("nftables"); err != nil {
		t.Fatal(err)
	}
}

func TestRenderNftContainsAccept(t *testing.T) {
	s := renderNft([]rule{{
		Action: "accept", Direction: "in", Protocol: "tcp",
		Source: "10.0.0.0/8", Destination: "*", DPort: "443",
	}})
	if s == "" || !containsAll(s, "table inet nsp", "accept", "10.0.0.0/8") {
		t.Fatal(s)
	}
	// Docker compose survival: forward must not default-drop.
	if contains(s, "hook forward") && contains(s, "policy drop") {
		// only fail if forward chain itself is policy drop
		if contains(s, "hook forward priority 10; policy drop") {
			t.Fatal("forward policy drop would break Docker:", s)
		}
	}
	if !contains(s, "hook forward priority 10; policy accept") {
		t.Fatal("expected forward policy accept:", s)
	}
	if !contains(s, "docker0") {
		t.Fatal("expected docker iface accept:", s)
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !contains(s, p) {
			return false
		}
	}
	return true
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		(func() bool {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		})())
}
