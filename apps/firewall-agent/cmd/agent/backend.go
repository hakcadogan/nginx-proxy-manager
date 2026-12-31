package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

var (
	cidrRe  = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$|^[0-9a-fA-F:]+(/\d{1,3})?$`)
	portRe  = regexp.MustCompile(`^\d{1,5}(-\d{1,5})?$`)
	ifaceRe = regexp.MustCompile(`^[A-Za-z0-9._-]{0,32}$`)
)

func validateRules(req applyReq) error {
	sshPort := strings.TrimSpace(req.ManagementSSHPort)
	if sshPort == "" {
		sshPort = "22"
	}
	if !portRe.MatchString(sshPort) {
		return fmt.Errorf("invalid management_ssh_port")
	}
	for i, r := range req.Rules {
		if r.Action != "accept" && r.Action != "drop" && r.Action != "reject" {
			return fmt.Errorf("rule %d: invalid action", i)
		}
		if r.Direction != "in" && r.Direction != "out" && r.Direction != "forward" {
			return fmt.Errorf("rule %d: invalid direction", i)
		}
		switch r.Protocol {
		case "any", "tcp", "udp", "icmp", "":
		default:
			return fmt.Errorf("rule %d: invalid protocol", i)
		}
		for _, field := range []string{r.Source, r.Destination} {
			if field == "" || field == "*" || field == "any" {
				continue
			}
			if !cidrRe.MatchString(field) {
				if ip := net.ParseIP(field); ip == nil {
					return fmt.Errorf("rule %d: invalid address %q", i, field)
				}
			}
		}
		for _, p := range []string{r.DPort, r.SPort} {
			if p == "" || p == "*" || p == "any" {
				continue
			}
			if !portRe.MatchString(p) {
				return fmt.Errorf("rule %d: invalid port %q", i, p)
			}
			if err := checkPortRange(p); err != nil {
				return fmt.Errorf("rule %d: %w", i, err)
			}
		}
		if !ifaceRe.MatchString(r.Interface) {
			return fmt.Errorf("rule %d: invalid interface", i)
		}
	}
	// Management lockout guard (REQ-FW-007): require accept for SSH from each management CIDR.
	if len(req.ManagementCIDRs) > 0 {
		for _, cidr := range req.ManagementCIDRs {
			cidr = strings.TrimSpace(cidr)
			if cidr == "" {
				continue
			}
			if !hasManagementAllow(req.Rules, cidr, sshPort) {
				return fmt.Errorf("management lockout: missing accept for SSH %s from %s", sshPort, cidr)
			}
		}
	}
	return nil
}

func checkPortRange(p string) error {
	parts := strings.Split(p, "-")
	a, err := strconv.Atoi(parts[0])
	if err != nil || a < 1 || a > 65535 {
		return fmt.Errorf("invalid port")
	}
	if len(parts) == 2 {
		b, err := strconv.Atoi(parts[1])
		if err != nil || b < 1 || b > 65535 || b < a {
			return fmt.Errorf("invalid port range")
		}
	}
	return nil
}

func hasManagementAllow(rules []rule, cidr, sshPort string) bool {
	for _, r := range rules {
		if !rEnabledAction(r, "accept") {
			continue
		}
		if r.Direction != "in" && r.Direction != "" {
			continue
		}
		proto := r.Protocol
		if proto != "" && proto != "any" && proto != "tcp" {
			continue
		}
		src := normAny(r.Source)
		if src != "*" && src != cidr {
			continue
		}
		if normAny(r.SPort) != "*" {
			continue
		}
		dp := normAny(r.DPort)
		if dp == "*" || dp == sshPort || portCovers(dp, sshPort) {
			return true
		}
	}
	return false
}

func rEnabledAction(r rule, action string) bool {
	return r.Action == action
}

func normAny(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "any" {
		return "*"
	}
	return s
}

func portCovers(spec, port string) bool {
	if !strings.Contains(spec, "-") {
		return spec == port
	}
	parts := strings.Split(spec, "-")
	a, _ := strconv.Atoi(parts[0])
	b, _ := strconv.Atoi(parts[1])
	p, _ := strconv.Atoi(port)
	return p >= a && p <= b
}

func listRules(backend string) ([]rule, string, error) {
	switch backend {
	case "nftables":
		out, err := exec.Command("nft", "-a", "list", "ruleset").CombinedOutput()
		raw := string(out)
		if err != nil {
			return nil, raw, fmt.Errorf("nft list: %w (%s)", err, raw)
		}
		return parseNftList(raw), raw, nil
	case "iptables":
		out, err := exec.Command("iptables-save").CombinedOutput()
		raw := string(out)
		if err != nil {
			return nil, raw, err
		}
		return parseIptablesSave(raw), raw, nil
	case "ufw":
		out, err := exec.Command("ufw", "status", "verbose").CombinedOutput()
		raw := string(out)
		if err == nil && strings.TrimSpace(raw) != "" {
			if rules := parseUFW(raw); len(rules) > 0 {
				return rules, raw, nil
			}
		}
		// Fallback: read UFW's own user.rules (works under systemd hardening).
		b, rerr := os.ReadFile("/etc/ufw/user.rules")
		if rerr != nil {
			if err != nil {
				return nil, raw, fmt.Errorf("ufw status: %w; user.rules: %v", err, rerr)
			}
			return nil, raw, fmt.Errorf("ufw user.rules: %w", rerr)
		}
		fileRaw := string(b)
		return parseUFWUserRulesFile(fileRaw), fileRaw, nil
	case "firewalld":
		out, err := exec.Command("firewall-cmd", "--list-all").CombinedOutput()
		raw := string(out)
		if err != nil {
			return nil, raw, err
		}
		return parseFirewalld(raw), raw, nil
	default:
		return nil, "", fmt.Errorf("unsupported backend %q", backend)
	}
}

func parseNftList(raw string) []rule {
	var rules []rule
	table, chain, dir := "", "", ""
	skipTable, skipChain := false, false
	depth := 0
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "table ") {
			table = nftIdent(t)
			skipTable = nftSkipTable(table)
			chain, dir = "", ""
			skipChain = skipTable
			depth = strings.Count(t, "{") - strings.Count(t, "}")
			if depth < 0 {
				depth = 0
			}
			continue
		}
		if strings.HasPrefix(t, "chain ") {
			chain = nftIdent(t)
			dir = nftChainDirection(chain)
			skipChain = skipTable || nftSkipChain(chain)
			depth += strings.Count(t, "{") - strings.Count(t, "}")
			continue
		}
		if strings.HasPrefix(t, "}") || t == "}" {
			depth -= strings.Count(t, "}")
			if depth <= 1 {
				chain, dir = "", ""
				skipChain = skipTable
			}
			if depth <= 0 {
				table, chain, dir = "", "", ""
				skipTable, skipChain = false, false
				depth = 0
			}
			continue
		}
		if strings.HasPrefix(t, "type ") {
			hookDir, skipHook := nftHook(t)
			if skipHook {
				skipChain = true
			}
			if hookDir != "" {
				dir = hookDir
			}
			continue
		}
		if skipTable || skipChain || table == "" || chain == "" || dir == "" {
			continue
		}
		rules = append(rules, parseNftRuleLine(t, dir)...)
	}
	return rules
}

func nftIdent(line string) string {
	f := strings.Fields(strings.TrimSuffix(strings.TrimSpace(line), "{"))
	if len(f) == 0 {
		return ""
	}
	return strings.Trim(f[len(f)-1], `"`)
}

func nftSkipTable(name string) bool {
	switch strings.ToLower(name) {
	case "nat", "raw", "mangle":
		return true
	}
	return strings.Contains(strings.ToLower(name), "docker")
}

func nftSkipChain(name string) bool {
	n := strings.ToLower(name)
	if n == "" || strings.Contains(n, "docker") || strings.HasPrefix(n, "kube-") || strings.HasPrefix(n, "cali-") || strings.HasPrefix(n, "cni-") {
		return true
	}
	switch {
	case strings.HasPrefix(n, "ufw-before"), strings.HasPrefix(n, "ufw-after"),
		strings.HasPrefix(n, "ufw-reject"), strings.HasPrefix(n, "ufw-track"),
		strings.HasPrefix(n, "ufw-logging"), strings.HasPrefix(n, "ufw-skip"),
		strings.HasPrefix(n, "ufw-not-local"):
		return true
	}
	return false
}

func nftChainDirection(name string) string {
	switch strings.ToLower(name) {
	case "input", "ufw-user-input", "ufw-user-limit":
		return "in"
	case "output", "ufw-user-output":
		return "out"
	case "forward", "ufw-user-forward":
		return "forward"
	default:
		return ""
	}
}

func nftHook(line string) (dir string, skip bool) {
	if !strings.Contains(line, "hook ") {
		return "", false
	}
	switch {
	case strings.Contains(line, "hook input"):
		return "in", false
	case strings.Contains(line, "hook output"):
		return "out", false
	case strings.Contains(line, "hook forward"):
		return "forward", false
	default:
		return "", true
	}
}

var (
	nftCounterRe = regexp.MustCompile(`\bcounter packets \d+ bytes \d+`)
	nftHandleRe  = regexp.MustCompile(`\s*# handle \d+\s*$`)
	nftCommentRe = regexp.MustCompile(`\bcomment "([^"]*)"`)
	nftSaddrRe   = regexp.MustCompile(`(?:^|\s)ip6? saddr (?:!=\s*)?(\{[^}]+\}|\S+)`)
	nftDaddrRe   = regexp.MustCompile(`(?:^|\s)ip6? daddr (?:!=\s*)?(\{[^}]+\}|\S+)`)
	nftDportRe   = regexp.MustCompile(`(?:^|\s)(tcp|udp) dport (?:!=\s*)?(\{[^}]+\}|\S+)`)
	nftSportRe   = regexp.MustCompile(`(?:^|\s)(tcp|udp) sport (?:!=\s*)?(\{[^}]+\}|\S+)`)
	nftProtoRe   = regexp.MustCompile(`\bmeta l4proto (tcp|udp|icmp)\b`)
	nftIifRe     = regexp.MustCompile(`(?:^|\s)iifname (?:!=\s*)?(\{[^}]+\}|"[^"]+"|\S+)`)
	nftIifOnlyRe = regexp.MustCompile(`(?:^|\s)iif (?:!=\s*)?(\{[^}]+\}|"[^"]+"|\S+)`)
	nftNegRe     = regexp.MustCompile(`\b(saddr|daddr|dport|sport|iifname|iif)\s+!=`)
)

func parseNftRuleLine(line, dir string) []rule {
	raw := strings.TrimSpace(line)
	t := nftHandleRe.ReplaceAllString(raw, "")
	t = nftCounterRe.ReplaceAllString(t, " ")
	comment := ""
	if m := nftCommentRe.FindStringSubmatch(t); len(m) == 2 {
		comment = m[1]
		t = nftCommentRe.ReplaceAllString(t, " ")
	}
	t = strings.Join(strings.Fields(t), " ")
	low := strings.ToLower(t)
	if strings.Contains(low, "ct state") || strings.Contains(low, " jump ") || strings.HasPrefix(low, "jump ") ||
		strings.Contains(low, " goto ") || strings.Contains(low, " masquerade") || strings.Contains(low, " dnat") ||
		strings.Contains(low, " snat") || strings.Contains(low, " redirect") || strings.Contains(low, " return") {
		return nil
	}
	if nftNegRe.MatchString(low) {
		return nil
	}
	action := nftVerdict(t)
	if action == "" {
		return nil
	}
	if strings.Contains(low, "oifname") && !nftSaddrRe.MatchString(t) && !nftDportRe.MatchString(t) && !nftIifRe.MatchString(t) && !nftIifOnlyRe.MatchString(t) {
		return nil
	}
	ifaces := nftIfaceList(t)
	if len(ifaces) > 0 && dockerOrLoopbackOnly(ifaces) {
		return nil
	}
	iface := ""
	if len(ifaces) == 1 {
		iface = ifaces[0]
	} else if len(ifaces) > 1 {
		return nil
	}
	sources := nftAddrs(nftSaddrRe, t)
	dests := nftAddrs(nftDaddrRe, t)
	proto, ports := nftProtoPorts(t)
	sports := nftSportPorts(t)
	if len(sources) == 0 {
		sources = []string{"*"}
	}
	if len(dests) == 0 {
		dests = []string{"*"}
	}
	if len(ports) == 0 {
		ports = []string{"*"}
	}
	if len(sports) == 0 {
		sports = []string{"*"}
	}
	if proto == "" {
		proto = "any"
	}
	var out []rule
	for _, src := range sources {
		for _, dst := range dests {
			for _, port := range ports {
				for _, sport := range sports {
					r := rule{
						Action: action, Direction: dir, Protocol: proto,
						Source: src, Destination: dst, DPort: port, SPort: sport,
						Interface: iface, Comment: comment, Raw: raw,
					}
					if !nftMeaningful(r) {
						continue
					}
					out = append(out, r)
					if len(out) >= 32 {
						return out
					}
				}
			}
		}
	}
	return out
}

func nftVerdict(line string) string {
	fields := strings.Fields(line)
	for i := len(fields) - 1; i >= 0; i-- {
		switch strings.ToLower(fields[i]) {
		case "accept", "drop", "reject":
			return strings.ToLower(fields[i])
		}
	}
	return ""
}

func nftAddrs(re *regexp.Regexp, line string) []string {
	m := re.FindStringSubmatch(line)
	if len(m) < 2 {
		return nil
	}
	var out []string
	for _, part := range nftSet(m[1]) {
		if cidr, ok := normalizeAddr(part); ok {
			out = append(out, cidr)
		}
	}
	return out
}

func nftProtoPorts(line string) (string, []string) {
	proto := ""
	if m := nftProtoRe.FindStringSubmatch(line); len(m) == 2 {
		proto = m[1]
	}
	if strings.Contains(line, "icmp type") || strings.Contains(line, "ip protocol icmp") {
		proto = "icmp"
	}
	m := nftDportRe.FindStringSubmatch(line)
	if len(m) < 3 {
		return proto, nil
	}
	if proto == "" || proto == "any" {
		proto = m[1]
	}
	var ports []string
	for _, p := range nftSet(m[2]) {
		p = strings.Trim(p, `"`)
		if portRe.MatchString(p) {
			ports = append(ports, p)
		}
	}
	return proto, ports
}

func nftSportPorts(line string) []string {
	m := nftSportRe.FindStringSubmatch(line)
	if len(m) < 3 {
		return nil
	}
	var ports []string
	for _, p := range nftSet(m[2]) {
		p = strings.Trim(p, `"`)
		if portRe.MatchString(p) {
			ports = append(ports, p)
		}
	}
	return ports
}

func nftIfaceList(line string) []string {
	m := nftIifRe.FindStringSubmatch(line)
	if len(m) < 2 {
		m = nftIifOnlyRe.FindStringSubmatch(line)
	}
	if len(m) < 2 {
		return nil
	}
	var out []string
	for _, part := range nftSet(m[1]) {
		part = strings.Trim(part, `"`)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func nftSet(v string) []string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") {
		v = strings.TrimSuffix(strings.TrimPrefix(v, "{"), "}")
		parts := strings.Split(v, ",")
		var out []string
		for _, p := range parts {
			p = strings.Trim(strings.TrimSpace(p), `"`)
			if p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return []string{strings.Trim(v, `"`)}
}

func normalizeV4(s string) (string, bool) {
	cidr, ok := normalizeAddr(s)
	if !ok || addrFamily(cidr) != "ip" {
		return "", false
	}
	return cidr, true
}

// normalizeAddr keeps IPv4 and IPv6 addresses/CIDRs (REQ-FW-005).
func normalizeAddr(s string) (string, bool) {
	s = strings.Trim(strings.TrimSpace(s), `"`)
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String() + "/32", true
		}
		return ip.String() + "/128", true
	}
	_, network, err := net.ParseCIDR(s)
	if err != nil {
		return "", false
	}
	return network.String(), true
}

// addrFamily returns "ip" or "ip6". Empty means any/unspecified.
func addrFamily(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" || s == "any" {
		return ""
	}
	if ip := net.ParseIP(s); ip != nil {
		if ip.To4() != nil {
			return "ip"
		}
		return "ip6"
	}
	ip, _, err := net.ParseCIDR(s)
	if err != nil {
		return ""
	}
	if ip.To4() != nil {
		return "ip"
	}
	return "ip6"
}

func nftAddrMatch(kind, addr string) string {
	fam := addrFamily(addr)
	if fam == "" {
		fam = "ip"
	}
	return fam + " " + kind + " " + addr
}

// ruleFamily is "ip", "ip6", "both", or "none" when source and dest disagree.
func ruleFamily(r rule) string {
	sf := addrFamily(normAny(r.Source))
	df := addrFamily(normAny(r.Destination))
	switch {
	case sf == "" && df == "":
		return "both"
	case sf == "":
		return df
	case df == "":
		return sf
	case sf == df:
		return sf
	default:
		return "none"
	}
}

func ruleFitsFamily(r rule, fam string) bool {
	f := ruleFamily(r)
	return f == "both" || f == fam
}

func dockerOrLoopbackOnly(ifaces []string) bool {
	if len(ifaces) == 0 {
		return false
	}
	for _, iface := range ifaces {
		if !isInfraIface(iface) {
			return false
		}
	}
	return true
}

func isInfraIface(s string) bool {
	l := strings.ToLower(strings.Trim(s, `"`))
	return l == "lo" || l == "docker0" || strings.HasPrefix(l, "docker") || strings.HasPrefix(l, "br-") || strings.HasPrefix(l, "veth")
}

func nftMeaningful(r rule) bool {
	// Protocol alone is not enough — UFW/nft helper chains yield "tcp accept" with no port.
	if r.Source != "" && r.Source != "*" {
		return true
	}
	if r.Destination != "" && r.Destination != "*" {
		return true
	}
	if r.DPort != "" && r.DPort != "*" {
		return true
	}
	if r.SPort != "" && r.SPort != "*" {
		return true
	}
	if r.Interface != "" && !isInfraIface(r.Interface) {
		return true
	}
	return false
}

func parseIptablesSave(raw string) []rule {
	var rules []rule
	chain := ""
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "*") || t == "COMMIT" || t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(t, ":") {
			continue
		}
		if strings.HasPrefix(t, "-A ") {
			fields := strings.Fields(t)
			if len(fields) < 2 {
				continue
			}
			chain = fields[1]
			if nftSkipChain(chain) || mapChain(chain) == "" {
				continue
			}
			if strings.Contains(t, "ESTABLISHED") || strings.Contains(t, "--ctstate") {
				continue
			}
			r := rule{Raw: t, Direction: mapChain(chain), Protocol: "any", Source: "*", Destination: "*", DPort: "*", Action: ""}
			for i := 0; i < len(fields); i++ {
				switch fields[i] {
				case "-p":
					if i+1 < len(fields) {
						r.Protocol = strings.ToLower(fields[i+1])
					}
				case "-s":
					if i+1 < len(fields) {
						if cidr, ok := normalizeV4(fields[i+1]); ok {
							r.Source = cidr
						}
					}
				case "-d":
					if i+1 < len(fields) {
						if cidr, ok := normalizeV4(fields[i+1]); ok {
							r.Destination = cidr
						}
					}
				case "--dport":
					if i+1 < len(fields) {
						r.DPort = fields[i+1]
					}
				case "--sport":
					if i+1 < len(fields) {
						r.SPort = fields[i+1]
					}
				case "-j":
					if i+1 < len(fields) {
						j := strings.ToLower(fields[i+1])
						switch j {
						case "accept", "drop", "reject":
							r.Action = j
						default:
							r.Action = ""
						}
					}
				case "-i":
					if i+1 < len(fields) {
						r.Interface = fields[i+1]
					}
				}
			}
			if r.Action == "" || isInfraIface(r.Interface) || !nftMeaningful(r) {
				continue
			}
			rules = append(rules, r)
		}
	}
	return rules
}

func mapChain(c string) string {
	return nftChainDirection(c)
}

var ufwRuleRe = regexp.MustCompile(`(?i)^(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT)\s+(.+)$`)

func parseUFW(raw string) []rule {
	var rules []rule
	inTable := false
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "--") {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		low := strings.ToLower(t)
		if strings.Contains(low, "(v6)") {
			continue
		}
		m := ufwRuleRe.FindStringSubmatch(t)
		if len(m) != 5 {
			continue
		}
		to, actionWord, dirWord, from := strings.TrimSpace(m[1]), strings.ToLower(m[2]), strings.ToLower(m[3]), strings.TrimSpace(m[4])
		action := "accept"
		switch actionWord {
		case "deny":
			action = "drop"
		case "reject":
			action = "reject"
		case "limit":
			action = "accept"
		}
		dir := "in"
		if dirWord == "out" {
			dir = "out"
		}
		port, proto, iface := parseUFWTo(to)
		src := parseUFWFrom(from)
		r := rule{
			Action: action, Direction: dir, Protocol: proto,
			Source: src, Destination: "*", DPort: port,
			Interface: iface, Raw: t,
		}
		if !nftMeaningful(r) {
			continue
		}
		rules = append(rules, r)
	}
	return rules
}

func parseUFWTo(to string) (port, proto, iface string) {
	port, proto, iface = "*", "any", ""
	to = strings.TrimSpace(to)
	low := strings.ToLower(to)
	if low == "anywhere" {
		return "*", "any", ""
	}
	if i := strings.Index(low, " on "); i >= 0 {
		iface = strings.TrimSpace(to[i+4:])
		to = strings.TrimSpace(to[:i])
		low = strings.ToLower(to)
	}
	if low == "anywhere" {
		return "*", "any", iface
	}
	if strings.HasPrefix(low, "anywhere/") {
		p := strings.TrimPrefix(low, "anywhere/")
		if p == "tcp" || p == "udp" {
			return "*", p, iface
		}
	}
	if i := strings.LastIndex(to, "/"); i >= 0 {
		left, right := to[:i], strings.ToLower(to[i+1:])
		if right == "tcp" || right == "udp" {
			proto = right
			if portRe.MatchString(left) {
				port = left
			}
			return port, proto, iface
		}
	}
	if portRe.MatchString(to) {
		return to, "tcp", iface
	}
	return "*", "any", iface
}

func parseUFWFrom(from string) string {
	from = strings.TrimSpace(from)
	low := strings.ToLower(from)
	if from == "" || low == "anywhere" || low == "any" {
		return "*"
	}
	if cidr, ok := normalizeV4(from); ok {
		return cidr
	}
	return "*"
}

// parseUFWUserRulesFile reads /etc/ufw/user.rules iptables-style lines.
func parseUFWUserRulesFile(raw string) []rule {
	var rules []rule
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "-A ufw-user-input") && !strings.HasPrefix(t, "-A ufw-user-output") && !strings.HasPrefix(t, "-A ufw-user-forward") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) < 3 {
			continue
		}
		r := rule{Raw: t, Direction: mapChain(fields[1]), Protocol: "any", Source: "*", Destination: "*", DPort: "*", Action: ""}
		for i := 0; i < len(fields); i++ {
			switch fields[i] {
			case "-p":
				if i+1 < len(fields) {
					r.Protocol = strings.ToLower(fields[i+1])
				}
			case "-s":
				if i+1 < len(fields) {
					if cidr, ok := normalizeV4(fields[i+1]); ok {
						r.Source = cidr
					}
				}
			case "-d":
				if i+1 < len(fields) {
					if cidr, ok := normalizeV4(fields[i+1]); ok {
						r.Destination = cidr
					}
				}
			case "--dport":
				if i+1 < len(fields) {
					r.DPort = fields[i+1]
				}
			case "--sport":
				if i+1 < len(fields) {
					r.SPort = fields[i+1]
				}
			case "-i":
				if i+1 < len(fields) {
					r.Interface = fields[i+1]
				}
			case "-j":
				if i+1 < len(fields) {
					j := strings.ToLower(fields[i+1])
					switch j {
					case "accept", "drop", "reject":
						r.Action = j
					}
				}
			}
		}
		if r.Action == "" || !nftMeaningful(r) {
			continue
		}
		rules = append(rules, r)
	}
	return rules
}

func parseFirewalld(raw string) []rule {
	var rules []rule
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		rules = append(rules, rule{
			Raw: t, Action: "accept", Direction: "in", Protocol: "any",
			Source: "*", Destination: "*", DPort: "*", Comment: "firewalld",
		})
	}
	return rules
}

func snapshot(backend string) (string, error) {
	switch backend {
	case "nftables", "ufw":
		// Only NSP table — full ruleset restore would fight Docker/iptables-nft/UFW.
		out, err := exec.Command("nft", "list", "table", "inet", "nsp").CombinedOutput()
		if err != nil {
			return "", nil // no prior NSP table
		}
		return string(out), nil
	case "iptables":
		out, err := exec.Command("iptables-save").CombinedOutput()
		return string(out), err
	case "firewalld":
		out, err := exec.Command("firewall-cmd", "--list-all").CombinedOutput()
		return string(out), err
	default:
		return "", fmt.Errorf("unsupported backend")
	}
}

func restoreSnapshot(backend, payload string) error {
	switch backend {
	case "nftables", "ufw":
		// Revert = drop NSP table, optionally reload previous NSP-only dump.
		_ = exec.Command("nft", "delete", "table", "inet", "nsp").Run()
		if strings.TrimSpace(payload) == "" {
			return nil
		}
		tmp, err := os.CreateTemp("", "nsp-fw-restore-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		if _, err := tmp.WriteString(payload); err != nil {
			tmp.Close()
			return err
		}
		tmp.Close()
		return runCmd("nft", "-f", tmp.Name())
	case "iptables":
		tmp, err := os.CreateTemp("", "nsp-fw-restore-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		if _, err := tmp.WriteString(payload); err != nil {
			tmp.Close()
			return err
		}
		tmp.Close()
		return runCmd("iptables-restore", tmp.Name())
	case "firewalld":
		return fmt.Errorf("%s rollback of opaque snapshot not automated; restore manually from last-good file", backend)
	default:
		return fmt.Errorf("unsupported backend")
	}
}

func renderApply(backend string, rules []rule) (string, error) {
	switch backend {
	case "nftables", "none", "ufw":
		// UFW stays the host manager for its own rules; NSP apply writes inet nsp beside it.
		return renderNft(rules), nil
	case "iptables":
		return renderIptablesFamily(rules, "ip"), nil
	case "firewalld":
		return "", fmt.Errorf("%s apply via structured rules not supported yet; use nftables or ufw host", backend)
	default:
		return "", fmt.Errorf("unsupported backend %q", backend)
	}
}

func nspTableActive() bool {
	err := exec.Command("nft", "list", "table", "inet", "nsp").Run()
	return err == nil
}

// stopNSP removes the NSP-managed policy (REQ-FW-009). Does not disable host nft/iptables itself.
func stopNSP(backend string) error {
	switch backend {
	case "nftables", "none", "ufw":
		_ = exec.Command("nft", "delete", "table", "inet", "nsp").Run()
		clearDockerUserPublish()
		return nil
	case "iptables":
		// Full filter replace is unsafe with Docker; stop = attempt to remove NSP markers if present.
		_ = exec.Command("iptables", "-F", "NSP").Run()
		_ = exec.Command("iptables", "-X", "NSP").Run()
		clearDockerUserPublish()
		return nil
	case "firewalld":
		return fmt.Errorf("%s stop of NSP policy not supported; use nftables backend", backend)
	default:
		return fmt.Errorf("unsupported backend %q", backend)
	}
}

func applyRules(backend string, rules []rule) error {
	script, err := renderApply(backend, rules)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "nsp-fw-apply-*")
	if err != nil {
		return err
	}
	path := tmp.Name()
	defer os.Remove(path)
	if _, err := tmp.WriteString(script); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	switch backend {
	case "nftables", "none", "ufw":
		// Replace filter table used by NSP; flush only inet nsp table then load.
		_ = exec.Command("nft", "delete", "table", "inet", "nsp").Run()
		if err := runCmd("nft", "-f", path); err != nil {
			return err
		}
		// Docker's ACCEPT lives in iptables-nft `ip filter`; DOCKER-USER is the reliable gate.
		if err := syncDockerUserPublish(rules); err != nil {
			return fmt.Errorf("nft ok but DOCKER-USER sync failed: %w", err)
		}
		return nil
	case "iptables":
		if err := runCmd("iptables-restore", path); err != nil {
			return err
		}
		if ip6tablesFilterReady() {
			if err := restoreIP6Tables(rules); err != nil {
				return err
			}
		}
		return syncDockerUserPublish(rules)
	default:
		return fmt.Errorf("unsupported backend")
	}
}

// syncDockerUserPublish installs publish-port filters in Docker's DOCKER-USER chain.
// Docker ACCEPT is in iptables-nft `ip filter`; without DOCKER-USER jump, nft inet alone
// is often bypassed. Host publish port = --ctorigdstport; also mirror --dport (80:80).
func syncDockerUserPublish(rules []rule) error {
	if _, err := exec.LookPath("iptables"); err != nil {
		return nil
	}
	_ = exec.Command("iptables", "-t", "filter", "-N", "DOCKER-USER").Run()
	if err := runCmd("iptables", "-t", "filter", "-F", "DOCKER-USER"); err != nil {
		return err
	}
	if err := ensureDockerUserJump(); err != nil {
		return err
	}
	base := [][]string{
		{"-A", "DOCKER-USER", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"},
		{"-A", "DOCKER-USER", "-i", "docker0", "-j", "RETURN"},
		{"-A", "DOCKER-USER", "-i", "docker+", "-j", "RETURN"},
		{"-A", "DOCKER-USER", "-i", "br-+", "-j", "RETURN"},
		{"-A", "DOCKER-USER", "-i", "veth+", "-j", "RETURN"},
	}
	for _, a := range base {
		if err := runCmd("iptables", append([]string{"-t", "filter"}, a...)...); err != nil {
			return err
		}
	}
	if err := syncDockerUserFamily("iptables", rules, "ip"); err != nil {
		return err
	}
	if ip6tablesFilterReady() {
		if err := syncDockerUserFamily("ip6tables", rules, "ip6"); err != nil {
			return err
		}
	}
	return nil
}

func ip6tablesFilterReady() bool {
	if _, err := exec.LookPath("ip6tables"); err != nil {
		return false
	}
	return exec.Command("ip6tables", "-t", "filter", "-S").Run() == nil
}

func syncDockerUserFamily(bin string, rules []rule, fam string) error {
	if bin != "iptables" {
		_ = exec.Command(bin, "-t", "filter", "-N", "DOCKER-USER").Run()
		if err := runCmd(bin, "-t", "filter", "-F", "DOCKER-USER"); err != nil {
			return err
		}
		if err := ensureDockerUserJumpBin(bin); err != nil {
			return err
		}
		base := [][]string{
			{"-A", "DOCKER-USER", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"},
			{"-A", "DOCKER-USER", "-i", "docker0", "-j", "RETURN"},
			{"-A", "DOCKER-USER", "-i", "docker+", "-j", "RETURN"},
			{"-A", "DOCKER-USER", "-i", "br-+", "-j", "RETURN"},
			{"-A", "DOCKER-USER", "-i", "veth+", "-j", "RETURN"},
		}
		for _, a := range base {
			if err := runCmd(bin, append([]string{"-t", "filter"}, a...)...); err != nil {
				return err
			}
		}
	}
	for _, r := range rules {
		if r.Direction == "out" || !ruleFitsFamily(r, fam) {
			continue
		}
		if err := runCmd(bin, dockerUserRuleArgs(r, true)...); err != nil {
			return err
		}
		if err := runCmd(bin, dockerUserRuleArgs(r, false)...); err != nil {
			return err
		}
	}
	return runCmd(bin, "-t", "filter", "-A", "DOCKER-USER", "-j", "DROP")
}

func ensureDockerUserJumpBin(bin string) error {
	out, err := exec.Command(bin, "-t", "filter", "-S", "FORWARD").CombinedOutput()
	if err != nil {
		_ = exec.Command(bin, "-t", "filter", "-N", "FORWARD").Run()
		_ = exec.Command(bin, "-t", "filter", "-P", "FORWARD", "ACCEPT").Run()
	}
	if strings.Contains(string(out), "-j DOCKER-USER") {
		return nil
	}
	return runCmd(bin, "-t", "filter", "-I", "FORWARD", "1", "-j", "DOCKER-USER")
}

func ensureDockerUserJump() error {
	out, err := exec.Command("iptables", "-t", "filter", "-S", "FORWARD").CombinedOutput()
	if err != nil {
		// No FORWARD chain yet — Docker may create later; still insert best-effort.
		_ = exec.Command("iptables", "-t", "filter", "-N", "FORWARD").Run()
		_ = exec.Command("iptables", "-t", "filter", "-P", "FORWARD", "ACCEPT").Run()
	}
	if strings.Contains(string(out), "-j DOCKER-USER") {
		return nil
	}
	// Must be first so Docker ACCEPT later in FORWARD does not win first.
	return runCmd("iptables", "-t", "filter", "-I", "FORWARD", "1", "-j", "DOCKER-USER")
}

func clearDockerUserPublish() {
	if _, err := exec.LookPath("iptables"); err != nil {
		return
	}
	_ = exec.Command("iptables", "-t", "filter", "-F", "DOCKER-USER").Run()
	if ip6tablesFilterReady() {
		_ = exec.Command("ip6tables", "-t", "filter", "-F", "DOCKER-USER").Run()
	}
}

func dockerUserProtected() bool {
	if _, err := exec.LookPath("iptables"); err != nil {
		return false
	}
	out, err := exec.Command("iptables", "-t", "filter", "-S", "DOCKER-USER").CombinedOutput()
	if err != nil {
		return false
	}
	s := string(out)
	return strings.Contains(s, "-j DROP") && strings.Contains(s, "-j RETURN")
}

func dockerUserRuleArgs(r rule, originalDst bool) []string {
	args := []string{"-t", "filter", "-A", "DOCKER-USER"}
	if r.Interface != "" {
		args = append(args, "-i", r.Interface)
	}
	proto := normAny(r.Protocol)
	if proto != "*" {
		args = append(args, "-p", proto)
	}
	src := normAny(r.Source)
	if src != "*" {
		args = append(args, "-s", src)
	}
	dst := normAny(r.Destination)
	if dst != "*" {
		args = append(args, "-d", dst)
	}
	dp := normAny(r.DPort)
	if dp != "*" && (proto == "tcp" || proto == "udp" || proto == "*") {
		port := strings.ReplaceAll(dp, "-", ":")
		if originalDst {
			args = append(args, "-m", "conntrack", "--ctorigdstport", port)
		} else if proto == "tcp" || proto == "udp" {
			args = append(args, "--dport", port)
		}
	}
	sp := normAny(r.SPort)
	if sp != "*" && (proto == "tcp" || proto == "udp") {
		args = append(args, "--sport", strings.ReplaceAll(sp, "-", ":"))
	}
	args = append(args, "-j", strings.ToUpper(r.Action))
	return args
}

func renderNft(rules []rule) string {
	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("table inet nsp {\n")
	// priority 10: sit beside Docker/iptables-nft; do not own the whole stack alone.
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority 10; policy drop;\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("    iif lo accept\n")
	for _, r := range rules {
		if r.Direction != "in" && r.Direction != "" {
			continue
		}
		b.WriteString("    ")
		b.WriteString(nftExpr(r))
		b.WriteByte('\n')
	}
	b.WriteString("  }\n")
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority 10; policy accept;\n")
	for _, r := range rules {
		if r.Direction != "out" {
			continue
		}
		b.WriteString("    ")
		b.WriteString(nftExpr(r))
		b.WriteByte('\n')
	}
	b.WriteString("  }\n")
	// Early forward (priority -200): before Docker iptables-nft (0) and Docker nft backends.
	// Only packets TO docker bridges enter nsp_docker_in (avoid fragile oifname != wildcards).
	// Port match: ct original proto-dst = host publish port. DOCKER-USER synced in applyRules.
	// Chain names contain "docker" so import skips them (nftSkipChain).
	b.WriteString("  chain docker_publish {\n")
	b.WriteString("    type filter hook forward priority -200; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("    iifname { \"docker0\", \"docker*\", \"br-*\", \"veth*\" } accept\n")
	b.WriteString("    oifname { \"docker0\", \"docker*\", \"br-*\", \"veth*\" } jump nsp_docker_in\n")
	b.WriteString("  }\n")
	b.WriteString("  chain nsp_docker_in {\n")
	for _, r := range rules {
		if r.Direction != "in" && r.Direction != "" {
			continue
		}
		b.WriteString("    ")
		b.WriteString(nftExprMode(r, true))
		b.WriteByte('\n')
	}
	for _, r := range rules {
		if r.Direction != "forward" {
			continue
		}
		b.WriteString("    ")
		b.WriteString(nftExprMode(r, true))
		b.WriteByte('\n')
	}
	b.WriteString("    drop\n")
	b.WriteString("  }\n")
	// Late forward: NEVER policy-drop — compose bridge survival (RISK-23).
	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority 10; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

func nftExpr(r rule) string {
	return nftExprMode(r, false)
}

func nftExprMode(r rule, publish bool) string {
	var parts []string
	if r.Interface != "" {
		parts = append(parts, "iifname "+quoteIdent(r.Interface))
	}
	proto := normAny(r.Protocol)
	if proto != "*" {
		parts = append(parts, "meta l4proto "+proto)
	}
	src := normAny(r.Source)
	if src != "*" {
		parts = append(parts, nftAddrMatch("saddr", src))
	}
	dst := normAny(r.Destination)
	if dst != "*" {
		parts = append(parts, nftAddrMatch("daddr", dst))
	}
	dp := normAny(r.DPort)
	if dp != "*" {
		switch {
		case publish:
			// Host publish port (pre-DNAT). Works when host:container ports differ.
			parts = append(parts, "ct original proto-dst "+nftPort(dp))
		case proto == "tcp" || proto == "udp":
			parts = append(parts, proto+" dport "+nftPort(dp))
		}
	}
	sp := normAny(r.SPort)
	if sp != "*" && (proto == "tcp" || proto == "udp") {
		parts = append(parts, proto+" sport "+nftPort(sp))
	}
	parts = append(parts, r.Action)
	if c := strings.TrimSpace(r.Comment); c != "" {
		parts = append(parts, `comment `+strconv.Quote(c))
	}
	return strings.Join(parts, " ")
}

func nftPort(p string) string {
	if strings.Contains(p, "-") {
		a := strings.Split(p, "-")
		return "{" + a[0] + "-" + a[1] + "}"
	}
	return p
}

func quoteIdent(s string) string {
	return strconv.Quote(s)
}

func renderIptables(rules []rule) string {
	return renderIptablesFamily(rules, "ip")
}

func restoreIP6Tables(rules []rule) error {
	tmp, err := os.CreateTemp("", "nsp-fw-apply6-*")
	if err != nil {
		return err
	}
	path := tmp.Name()
	defer os.Remove(path)
	if _, err := tmp.WriteString(renderIptablesFamily(rules, "ip6")); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	return runCmd("ip6tables-restore", path)
}

func renderIptablesFamily(rules []rule, fam string) string {
	var b strings.Builder
	// WARNING: full *filter replace fights Docker. Prefer nftables backend.
	// DOCKER-USER runs before Docker's ACCEPT for published ports (same intent as
	// nft docker_publish). Bridge egress RETURNS so isolation chains still run.
	b.WriteString("*filter\n")
	b.WriteString(":INPUT DROP [0:0]\n")
	b.WriteString(":FORWARD ACCEPT [0:0]\n")
	b.WriteString(":OUTPUT ACCEPT [0:0]\n")
	b.WriteString(":DOCKER-USER - [0:0]\n")
	b.WriteString("-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n")
	b.WriteString("-A INPUT -i lo -j ACCEPT\n")
	b.WriteString("-A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n")
	b.WriteString("-A DOCKER-USER -i docker0 -j RETURN\n")
	b.WriteString("-A DOCKER-USER -i docker+ -j RETURN\n")
	b.WriteString("-A DOCKER-USER -i br-+ -j RETURN\n")
	b.WriteString("-A DOCKER-USER -i veth+ -j RETURN\n")
	for _, r := range rules {
		// Mirror inbound (+ explicit forward) onto published-port path.
		if r.Direction == "out" || !ruleFitsFamily(r, fam) {
			continue
		}
		var parts []string
		parts = append(parts, "-A", "DOCKER-USER")
		if r.Interface != "" {
			parts = append(parts, "-i", r.Interface)
		}
		proto := normAny(r.Protocol)
		if proto != "*" {
			parts = append(parts, "-p", proto)
		}
		src := normAny(r.Source)
		if src != "*" {
			parts = append(parts, "-s", src)
		}
		dst := normAny(r.Destination)
		if dst != "*" {
			parts = append(parts, "-d", dst)
		}
		dp := normAny(r.DPort)
		if dp != "*" && (proto == "tcp" || proto == "udp" || proto == "*") {
			parts = append(parts, "-m", "conntrack", "--ctorigdstport", strings.ReplaceAll(dp, "-", ":"))
		}
		sp := normAny(r.SPort)
		if sp != "*" && (proto == "tcp" || proto == "udp") {
			parts = append(parts, "--sport", strings.ReplaceAll(sp, "-", ":"))
		}
		parts = append(parts, "-j", strings.ToUpper(r.Action))
		b.WriteString(strings.Join(parts, " "))
		b.WriteByte('\n')
	}
	b.WriteString("-A DOCKER-USER -j DROP\n")
	for _, r := range rules {
		if !ruleFitsFamily(r, fam) {
			continue
		}
		chain := "INPUT"
		switch r.Direction {
		case "out":
			chain = "OUTPUT"
		case "forward":
			// Published-port path is DOCKER-USER above; skip duplicate FORWARD lines.
			continue
		}
		var parts []string
		parts = append(parts, "-A", chain)
		if r.Interface != "" && chain == "INPUT" {
			parts = append(parts, "-i", r.Interface)
		}
		proto := normAny(r.Protocol)
		if proto != "*" {
			parts = append(parts, "-p", proto)
		}
		src := normAny(r.Source)
		if src != "*" {
			parts = append(parts, "-s", src)
		}
		dst := normAny(r.Destination)
		if dst != "*" {
			parts = append(parts, "-d", dst)
		}
		dp := normAny(r.DPort)
		if dp != "*" && (proto == "tcp" || proto == "udp") {
			parts = append(parts, "--dport", dp)
		}
		sp := normAny(r.SPort)
		if sp != "*" && (proto == "tcp" || proto == "udp") {
			parts = append(parts, "--sport", sp)
		}
		j := strings.ToUpper(r.Action)
		parts = append(parts, "-j", j)
		b.WriteString(strings.Join(parts, " "))
		b.WriteByte('\n')
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w (%s)", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}
