package main

import (
	"strings"
	"testing"
)

func TestParseNftSkipsDockerAndKeepsHostRules(t *testing.T) {
	raw := `
table ip nat {
	chain DOCKER {
		iifname "docker0" counter packets 0 bytes 0 return
		iifname != "br-abc" tcp dport 80 counter packets 1 bytes 2 dnat to 172.18.0.2:80
	}
	chain POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 172.17.0.0/16 oifname != "docker0" masquerade
	}
}
table ip filter {
	chain DOCKER {
		iifname "docker0" counter packets 0 bytes 0 accept
		tcp dport 80 accept
	}
	chain INPUT {
		type filter hook input priority filter; policy accept;
	}
	chain FORWARD {
		type filter hook forward priority filter; policy accept;
		counter packets 0 bytes 0 jump DOCKER-USER
	}
}
table inet nsp {
	chain input {
		type filter hook input priority 10; policy drop;
		ct state established,related accept
		iif "lo" accept
		ip saddr 37.9.203.228/32 meta l4proto tcp tcp dport 22 accept
		ip saddr 172.16.0.0/12 meta l4proto tcp tcp dport 8092 accept
	}
	chain forward {
		type filter hook forward priority 10; policy accept;
		iifname { "docker0", "docker*", "br-*", "veth*" } accept
		oifname { "docker0", "docker*", "br-*", "veth*" } accept
	}
}
table ip filter {
	chain ufw-user-input {
		tcp dport 443 accept
	}
}
`
	rules := parseNftList(raw)
	if len(rules) != 3 {
		t.Fatalf("got %d rules, want 3 (ssh, agent, 443): %#v", len(rules), rules)
	}
	want := []rule{
		{Action: "accept", Direction: "in", Protocol: "tcp", Source: "37.9.203.228/32", DPort: "22"},
		{Action: "accept", Direction: "in", Protocol: "tcp", Source: "172.16.0.0/12", DPort: "8092"},
		{Action: "accept", Direction: "in", Protocol: "tcp", Source: "*", DPort: "443"},
	}
	for i, w := range want {
		g := rules[i]
		if g.Action != w.Action || g.Direction != w.Direction || g.Protocol != w.Protocol || g.Source != w.Source || g.DPort != w.DPort {
			t.Fatalf("rule %d = %+v, want %+v", i, g, w)
		}
	}
}

func TestParseUFWUserRulesFile(t *testing.T) {
	raw := `### tuple ### allow tcp 22 0.0.0.0/0 any 37.9.203.228 in
-A ufw-user-input -p tcp --dport 22 -s 37.9.203.228 -j ACCEPT
-A ufw-user-input -p tcp --dport 80 -j ACCEPT
-A ufw-user-input -j ACCEPT
-A ufw-before-input -j ACCEPT
`
	rules := parseUFWUserRulesFile(raw)
	if len(rules) != 2 {
		t.Fatalf("got %d: %#v", len(rules), rules)
	}
	if rules[0].Source != "37.9.203.228/32" || rules[0].DPort != "22" {
		t.Fatalf("%+v", rules[0])
	}
	if rules[1].DPort != "80" || rules[1].Source != "*" {
		t.Fatalf("%+v", rules[1])
	}
}

func TestParseUFWUserRules(t *testing.T) {
	raw := `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    37.9.203.228
80/tcp                     ALLOW IN    Anywhere
443/tcp                    ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
Anywhere                   DENY IN     198.51.100.10
22/tcp on eth0             ALLOW IN    203.0.113.10/32
`
	rules := parseUFW(raw)
	if len(rules) != 5 {
		t.Fatalf("got %d: %#v", len(rules), rules)
	}
	if rules[0].Source != "37.9.203.228/32" || rules[0].DPort != "22" || rules[0].Protocol != "tcp" || rules[0].Action != "accept" {
		t.Fatalf("ssh: %+v", rules[0])
	}
	if rules[1].DPort != "80" || rules[1].Source != "*" {
		t.Fatalf("http: %+v", rules[1])
	}
	if rules[3].Action != "drop" || rules[3].Source != "198.51.100.10/32" {
		t.Fatalf("deny: %+v", rules[3])
	}
	if rules[4].Interface != "eth0" || rules[4].Source != "203.0.113.10/32" {
		t.Fatalf("iface: %+v", rules[4])
	}
}

func TestParseIptablesSkipsDocker(t *testing.T) {
	raw := `*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -s 37.9.203.228/32 -p tcp --dport 22 -j ACCEPT
-A DOCKER -i docker0 -j ACCEPT
-A FORWARD -j DOCKER-USER
COMMIT
`
	rules := parseIptablesSave(raw)
	if len(rules) != 1 {
		t.Fatalf("got %d: %#v", len(rules), rules)
	}
	if rules[0].Source != "37.9.203.228/32" || rules[0].DPort != "22" || rules[0].Protocol != "tcp" {
		t.Fatalf("%+v", rules[0])
	}
}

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
	// Docker compose survival: late forward must not default-drop.
	if contains(s, "hook forward priority 10; policy drop") {
		t.Fatal("forward policy drop would break Docker:", s)
	}
	if !contains(s, "hook forward priority 10; policy accept") {
		t.Fatal("expected forward policy accept:", s)
	}
	if !contains(s, "docker0") {
		t.Fatal("expected docker iface accept:", s)
	}
}

func TestRenderNftDestination(t *testing.T) {
	s := renderNft([]rule{{
		Action: "drop", Direction: "out", Protocol: "tcp",
		Source: "*", Destination: "192.0.2.10/32", DPort: "443",
	}})
	if !contains(s, "ip daddr 192.0.2.10/32") {
		t.Fatal("expected destination match:", s)
	}
}

func TestRenderNftIPv6UsesIP6Saddr(t *testing.T) {
	src := "2a00:1880:a611:949d:18f6:5b0d:44fb:7006"
	s := renderNft([]rule{{
		Action: "reject", Direction: "in", Protocol: "any",
		Source: src, Destination: "*", DPort: "*",
	}})
	if !contains(s, "ip6 saddr "+src) {
		t.Fatal("expected ip6 saddr:", s)
	}
	if contains(s, "ip saddr "+src) {
		t.Fatal("IPv6 source must not use ip saddr:", s)
	}
}

func TestParseNftKeepsIPv6Source(t *testing.T) {
	raw := `
table inet nsp {
	chain input {
		type filter hook input priority 10; policy drop;
		ip6 saddr 2a00:1880:a611:949d::/64 reject
	}
}
`
	rules := parseNftList(raw)
	if len(rules) != 1 || rules[0].Source != "2a00:1880:a611:949d::/64" || rules[0].Action != "reject" {
		t.Fatalf("ipv6 import: %+v", rules)
	}
}

func TestRenderNftIPv6MirrorsDockerPublish(t *testing.T) {
	src := "2a00:1880:a611:949d:18f6:5b0d:44fb:7006"
	s := renderNft([]rule{{
		Action: "reject", Direction: "in", Protocol: "any",
		Source: src, Destination: "*", DPort: "*",
	}})
	if countSub(s, "ip6 saddr "+src) < 2 {
		t.Fatal("IPv6 inbound rule must mirror onto docker_publish:", s)
	}
}

func TestRuleFamilySplitsIPv6FromIptables(t *testing.T) {
	v6 := rule{Source: "2a00:1880:a611:949d::1", Destination: "*"}
	any := rule{Source: "*", Destination: "*"}
	if ruleFitsFamily(v6, "ip") || !ruleFitsFamily(v6, "ip6") {
		t.Fatal("ipv6 rule must stay off iptables")
	}
	if !ruleFitsFamily(any, "ip") || !ruleFitsFamily(any, "ip6") {
		t.Fatal("any/any must apply to both families")
	}
}

func TestRenderNftSourcePort(t *testing.T) {
	s := renderNft([]rule{{
		Action: "accept", Direction: "in", Protocol: "tcp",
		Source: "*", Destination: "*", DPort: "443", SPort: "51000",
	}})
	if !contains(s, "tcp sport 51000") || !contains(s, "tcp dport 443") {
		t.Fatal("expected source and destination ports:", s)
	}
}

func TestManagementAllowIgnoresSourcePortLock(t *testing.T) {
	req := applyReq{
		ManagementCIDRs:   []string{"203.0.113.10/32"},
		ManagementSSHPort: "22",
		Rules: []rule{{
			Action: "accept", Direction: "in", Protocol: "tcp",
			Source: "203.0.113.10/32", Destination: "*", DPort: "22", SPort: "51000",
		}},
	}
	if err := validateRules(req); err == nil {
		t.Fatal("SSH accept limited to one source port must not satisfy the management guard")
	}
}

func TestRenderNftDockerPublishMirrorsInbound(t *testing.T) {
	s := renderNft([]rule{
		{Action: "accept", Direction: "in", Protocol: "tcp", Source: "203.0.113.10/32", Destination: "*", DPort: "443"},
		{Action: "drop", Direction: "forward", Protocol: "tcp", Source: "198.51.100.0/24", Destination: "*", DPort: "8080"},
	})
	if !contains(s, "chain docker_publish") {
		t.Fatal("missing docker_publish chain:", s)
	}
	if !contains(s, "hook forward priority -200; policy accept") {
		t.Fatal("expected early forward before Docker:", s)
	}
	if !contains(s, "jump nsp_docker_in") {
		t.Fatal("expected jump to nsp_docker_in:", s)
	}
	if !contains(s, `iifname { "docker0", "docker*", "br-*", "veth*" } accept`) {
		t.Fatal("expected bridge egress accept:", s)
	}
	if !stringsHasSuffixDrop(s) {
		t.Fatal("expected terminal drop on published path:", s)
	}
	// Inbound rule mirrored into docker_publish (appears twice: input + docker_publish).
	if countSub(s, "203.0.113.10/32") < 2 {
		t.Fatal("inbound rule should mirror onto docker_publish:", s)
	}
	if !contains(s, "ct original proto-dst 443") {
		t.Fatal("publish path must match host port pre-DNAT:", s)
	}
	if !contains(s, "tcp dport 443") {
		t.Fatal("input path must still use tcp dport:", s)
	}
	if !contains(s, "198.51.100.0/24") {
		t.Fatal("explicit forward rule missing:", s)
	}
}

func TestRenderIptablesDockerUser(t *testing.T) {
	s := renderIptables([]rule{{
		Action: "accept", Direction: "in", Protocol: "tcp",
		Source: "10.0.0.0/8", Destination: "*", DPort: "443",
	}})
	if !containsAll(s, ":DOCKER-USER", "-A DOCKER-USER -i docker0 -j RETURN", "-A DOCKER-USER -j DROP") {
		t.Fatal(s)
	}
	if !contains(s, "-A DOCKER-USER -p tcp -s 10.0.0.0/8 -m conntrack --ctorigdstport 443 -j ACCEPT") {
		t.Fatal("mirrored inbound missing ctorigdstport:", s)
	}
	if !contains(s, "-A INPUT -p tcp -s 10.0.0.0/8 --dport 443 -j ACCEPT") {
		t.Fatal("input rule missing:", s)
	}
}

func TestRenderIptablesSkipsIPv6(t *testing.T) {
	src := "2a00:1880:a611:949d:18f6:5b0d:44fb:7006"
	s := renderIptables([]rule{{
		Action: "reject", Direction: "in", Protocol: "any",
		Source: src, Destination: "*", DPort: "*",
	}})
	if contains(s, src) {
		t.Fatal("iptables restore must not contain IPv6 source:", s)
	}
	s6 := renderIptablesFamily([]rule{{
		Action: "reject", Direction: "in", Protocol: "any",
		Source: src, Destination: "*", DPort: "*",
	}}, "ip6")
	if !contains(s6, "-s "+src) {
		t.Fatal("ip6tables restore must contain IPv6 source:", s6)
	}
}

func TestDockerUserRuleArgsUsesOrigDstPort(t *testing.T) {
	orig := strings.Join(dockerUserRuleArgs(rule{
		Action: "accept", Direction: "in", Protocol: "tcp",
		Source: "*", Destination: "*", DPort: "8190",
	}, true), " ")
	if !contains(orig, "--ctorigdstport 8190") {
		t.Fatal(orig)
	}
	post := strings.Join(dockerUserRuleArgs(rule{
		Action: "accept", Direction: "in", Protocol: "tcp",
		Source: "*", Destination: "*", DPort: "8190",
	}, false), " ")
	if !contains(post, "--dport 8190") {
		t.Fatal(post)
	}
}

func TestParseNftSkipsDockerPublishChain(t *testing.T) {
	raw := `
table inet nsp {
	chain input {
		type filter hook input priority 10; policy drop;
		ip saddr 37.9.203.228/32 meta l4proto tcp tcp dport 22 accept
	}
	chain docker_publish {
		type filter hook forward priority -10; policy accept;
		ip saddr 37.9.203.228/32 meta l4proto tcp tcp dport 22 accept
		drop
	}
}
`
	rules := parseNftList(raw)
	if len(rules) != 1 {
		t.Fatalf("docker_publish must not import mirrored rules, got %#v", rules)
	}
	if rules[0].DPort != "22" {
		t.Fatalf("%+v", rules[0])
	}
}

func stringsHasSuffixDrop(s string) bool {
	// Terminal drop must appear inside nsp_docker_in (after mirrored rules).
	idx := indexOf(s, "chain nsp_docker_in")
	if idx < 0 {
		return false
	}
	block := s[idx:]
	end := indexOf(block, "chain forward")
	if end > 0 {
		block = block[:end]
	}
	return contains(block, "\n    drop\n") || contains(block, "\n\tdrop\n")
}

func countSub(s, sub string) int {
	n, i := 0, 0
	for {
		j := indexOf(s[i:], sub)
		if j < 0 {
			return n
		}
		n++
		i += j + len(sub)
	}
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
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
