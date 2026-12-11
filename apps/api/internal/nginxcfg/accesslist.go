package nginxcfg

import (
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/models"
)

// AccessListGeoVar returns a safe nginx variable name for a peer-mode access list.
func AccessListGeoVar(id uuid.UUID) string {
	return "nsp_acl_" + strings.ReplaceAll(id.String(), "-", "")
}

// RenderAccessListGeoBlocks emits http{} geo maps for peer-mode lists used by hosts.
// Only enabled peer lists that appear in usedIDs are rendered.
func RenderAccessListGeoBlocks(lists map[string]models.AccessList, usedIDs map[string]bool) (string, error) {
	if len(usedIDs) == 0 {
		return "", nil
	}
	var b strings.Builder
	ids := make([]string, 0, len(usedIDs))
	for id := range usedIDs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		al, ok := lists[id]
		if !ok || !al.Enabled || !strings.EqualFold(al.MatchSource, "peer") {
			continue
		}
		block, err := renderPeerGeo(al)
		if err != nil {
			return "", err
		}
		b.WriteString(block)
	}
	return b.String(), nil
}

func renderPeerGeo(al models.AccessList) (string, error) {
	hasAllow := false
	for _, it := range al.Items {
		if strings.EqualFold(strings.TrimSpace(it.Directive), "allow") {
			hasAllow = true
			break
		}
	}
	def := "1"
	if hasAllow {
		def = "0"
	}
	varName := AccessListGeoVar(al.ID)
	var b strings.Builder
	b.WriteString(fmt.Sprintf("    # access_list peer geo: %s (REQ-PROXY-023)\n", escapeNginxString(al.Name)))
	// $realip_remote_addr = original peer before real_ip rewrite; equals remote_addr when unchanged.
	b.WriteString(fmt.Sprintf("    geo $realip_remote_addr $%s {\n", varName))
	b.WriteString(fmt.Sprintf("        default %s;\n", def))
	for _, it := range al.Items {
		dir := strings.ToLower(strings.TrimSpace(it.Directive))
		val := strings.TrimSpace(it.Value)
		if val == "" || strings.EqualFold(val, "all") {
			// "all" is client-mode only; peer geo uses default flag instead.
			continue
		}
		if err := ValidateIPCIDR(val); err != nil {
			return "", fmt.Errorf("access_list %s item %q: %w", al.Name, val, err)
		}
		flag := "0"
		if dir == "allow" {
			flag = "1"
		} else if dir != "deny" {
			return "", fmt.Errorf("access_list %s: invalid directive %q", al.Name, it.Directive)
		}
		b.WriteString(fmt.Sprintf("        %s %s;\n", escapeNginxString(val), flag))
	}
	b.WriteString("    }\n")
	return b.String(), nil
}

// RenderAccessListServer emits server{} directives for an assigned access list.
// client: classic allow/deny + deny all; peer: if ($geo = 0) return 403.
func RenderAccessListServer(al models.AccessList, indent string) (string, error) {
	if !al.Enabled {
		return "", nil
	}
	if len(al.Items) == 0 {
		return "", nil
	}
	src := strings.ToLower(strings.TrimSpace(al.MatchSource))
	if src == "" {
		src = "client"
	}
	switch src {
	case "peer":
		varName := AccessListGeoVar(al.ID)
		flag := "nsp_acl_block_" + strings.ReplaceAll(al.ID.String(), "-", "")
		var b strings.Builder
		b.WriteString(fmt.Sprintf("%s# access_list peer: %s (ACME challenge exempt)\n", indent, escapeNginxString(al.Name)))
		b.WriteString(fmt.Sprintf("%sset $%s \"\";\n", indent, flag))
		b.WriteString(fmt.Sprintf("%sif ($%s = 0) {\n", indent, varName))
		b.WriteString(fmt.Sprintf("%s    set $%s \"1\";\n", indent, flag))
		b.WriteString(fmt.Sprintf("%s}\n", indent))
		b.WriteString(fmt.Sprintf("%sif ($request_uri ~ \"^/.well-known/acme-challenge/\") {\n", indent))
		b.WriteString(fmt.Sprintf("%s    set $%s \"\";\n", indent, flag))
		b.WriteString(fmt.Sprintf("%s}\n", indent))
		b.WriteString(fmt.Sprintf("%sif ($%s = \"1\") {\n", indent, flag))
		b.WriteString(fmt.Sprintf("%s    return 403;\n", indent))
		b.WriteString(fmt.Sprintf("%s}\n", indent))
		return b.String(), nil
	case "client":
		return renderClientAccess(al, indent)
	default:
		return "", fmt.Errorf("access_list %s: invalid match_source %q", al.Name, al.MatchSource)
	}
}

func renderClientAccess(al models.AccessList, indent string) (string, error) {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("%s# access_list client: %s\n", indent, escapeNginxString(al.Name)))
	hasAllow := false
	hasDenyAll := false
	for _, it := range al.Items {
		dir := strings.ToLower(strings.TrimSpace(it.Directive))
		val := strings.TrimSpace(it.Value)
		if val == "" {
			continue
		}
		if !strings.EqualFold(val, "all") {
			if err := ValidateIPCIDR(val); err != nil {
				return "", fmt.Errorf("access_list %s item %q: %w", al.Name, val, err)
			}
		}
		safe := escapeNginxString(val)
		switch dir {
		case "allow":
			hasAllow = true
			b.WriteString(fmt.Sprintf("%sallow %s;\n", indent, safe))
		case "deny":
			if strings.EqualFold(val, "all") {
				hasDenyAll = true
			}
			b.WriteString(fmt.Sprintf("%sdeny %s;\n", indent, safe))
		default:
			return "", fmt.Errorf("access_list %s: invalid directive %q", al.Name, it.Directive)
		}
	}
	// NPM-style: if any allow present and no explicit deny all, close the list.
	if hasAllow && !hasDenyAll {
		b.WriteString(fmt.Sprintf("%sdeny all;\n", indent))
	}
	return b.String(), nil
}

// ValidateAccessList checks match_source and items before persist/render.
func ValidateAccessList(a models.AccessList) error {
	name := strings.TrimSpace(a.Name)
	if name == "" || len(name) > 128 {
		return fmt.Errorf("name required (max 128)")
	}
	src := strings.ToLower(strings.TrimSpace(a.MatchSource))
	if src != "client" && src != "peer" {
		return fmt.Errorf("match_source must be client or peer")
	}
	if a.Enabled && len(a.Items) == 0 {
		return fmt.Errorf("enabled access list requires at least one item")
	}
	if len(a.Items) > 2000 {
		return fmt.Errorf("too many items (max 2000)")
	}
	seen := map[string]bool{}
	for _, it := range a.Items {
		dir := strings.ToLower(strings.TrimSpace(it.Directive))
		if dir != "allow" && dir != "deny" {
			return fmt.Errorf("directive must be allow or deny")
		}
		val := strings.TrimSpace(it.Value)
		if strings.EqualFold(val, "all") {
			// nginx allow/deny all — allowed (NPM parity)
		} else if err := ValidateIPCIDR(val); err != nil {
			return fmt.Errorf("invalid ip/cidr %q", val)
		}
		key := dir + "|" + strings.ToLower(val)
		if !strings.EqualFold(val, "all") {
			key = dir + "|" + normalizeIPKey(val)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
	}
	return nil
}
