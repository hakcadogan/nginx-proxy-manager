package handlers

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/db"
	"github.com/nginx-proxy-waf/api/internal/fwagent"
	"github.com/nginx-proxy-waf/api/internal/models"
)

// FirewallHandler — host firewall desired state + agent apply (REQ-FW-*, REQ-API-016).
type FirewallHandler struct {
	Store *db.Store
	Agent *fwagent.Client
}

func (h *FirewallHandler) Status(w http.ResponseWriter, r *http.Request) {
	seeded := h.ensurePlatformDefaults(r.Context())
	if h.Agent == nil {
		WriteJSON(w, http.StatusOK, map[string]any{
			"configured": false, "active": false, "backend": "none",
			"detail":          "FIREWALL_AGENT_URL/TOKEN not set",
			"defaults_seeded": seeded,
		})
		return
	}
	st, err := h.Agent.Status(r.Context())
	if err != nil {
		WriteJSON(w, http.StatusOK, map[string]any{
			"configured": true, "reachable": false, "active": false, "backend": "unknown", "detail": err.Error(),
			"defaults_seeded": seeded,
		})
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"configured": true, "reachable": true,
		"ok": st.OK, "active": st.Active, "nsp_active": st.NspActive,
		"docker_user_active": st.DockerUserActive, "agent_build": st.AgentBuild,
		"backend": st.Backend, "detail": st.Detail,
		"defaults_seeded": seeded,
	})
}

func (h *FirewallHandler) LiveRules(w http.ResponseWriter, r *http.Request) {
	if h.Agent == nil {
		WriteError(w, http.StatusServiceUnavailable, "unavailable", "firewall agent not configured")
		return
	}
	rr, err := h.Agent.Rules(r.Context())
	if err != nil {
		WriteError(w, http.StatusBadGateway, "agent_error", err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, rr)
}

func (h *FirewallHandler) ImportLive(w http.ResponseWriter, r *http.Request) {
	if h.Agent == nil {
		WriteError(w, http.StatusServiceUnavailable, "unavailable", "firewall agent not configured")
		return
	}
	rr, err := h.Agent.Rules(r.Context())
	if err != nil {
		WriteError(w, http.StatusBadGateway, "agent_error", err.Error())
		return
	}
	var incoming []models.FWRule
	for i, n := range rr.Rules {
		r := normalizedToRule(n, i+1)
		if !importRuleMeaningful(r) {
			continue
		}
		incoming = append(incoming, r)
	}
	existing, err := h.Store.ListFWRules(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "import failed")
		return
	}
	drop, add := planFirewallImport(existing, incoming)
	if err := h.Store.ApplyFWImport(r.Context(), drop, add); err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "import failed")
		return
	}
	writeAudit(h.Store, r, "firewall.import", "firewall", rr.Backend, map[string]any{"count": len(add), "removed": len(drop)})
	WriteJSON(w, http.StatusOK, map[string]any{"imported": len(add), "removed": len(drop), "backend": rr.Backend})
}

// planFirewallImport refreshes a previous import and keeps rules typed in the panel.
// A live rule that matches a kept rule is not inserted again (REQ-FW-002).
func planFirewallImport(existing, incoming []models.FWRule) (drop []uuid.UUID, add []models.FWRule) {
	seen := map[string]struct{}{}
	maxP := 0
	for _, r := range existing {
		if isImportedFWRule(r) {
			if r.ID != uuid.Nil {
				drop = append(drop, r.ID)
			}
			continue
		}
		if r.Priority > maxP {
			maxP = r.Priority
		}
		seen[fwRuleKey(r)] = struct{}{}
	}
	n := 0
	for _, r := range incoming {
		key := fwRuleKey(r)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		n++
		r.Priority = maxP + n*10
		if strings.TrimSpace(r.ImportedRaw) == "" {
			r.ImportedRaw = "imported"
		}
		add = append(add, r)
	}
	return drop, add
}

func isImportedFWRule(r models.FWRule) bool {
	return strings.TrimSpace(r.ImportedRaw) != "" || strings.HasPrefix(r.Name, "imported-")
}

// importRuleMeaningful drops opaque "*/*" rows from broken nft dumps (REQ-FW-002).
func importRuleMeaningful(r models.FWRule) bool {
	if r.SourceKind == "cidr" && strings.TrimSpace(r.SourceValue) != "" {
		return true
	}
	if r.DestKind == "cidr" && strings.TrimSpace(r.DestValue) != "" {
		return true
	}
	if r.PortKind == "port" && strings.TrimSpace(r.PortValue) != "" {
		return true
	}
	if r.SportKind == "port" && strings.TrimSpace(r.SportValue) != "" {
		return true
	}
	if r.SourceKind == "group" || r.DestKind == "group" || r.PortKind == "group" || r.SportKind == "group" {
		return true
	}
	if strings.TrimSpace(r.Interface) != "" {
		return true
	}
	return false
}

func fwRuleKey(r models.FWRule) string {
	src, dst, port, sport := "*", "*", "*", "*"
	if r.SourceKind == "cidr" && strings.TrimSpace(r.SourceValue) != "" {
		src = strings.TrimSpace(r.SourceValue)
	}
	if r.DestKind == "cidr" && strings.TrimSpace(r.DestValue) != "" {
		dst = strings.TrimSpace(r.DestValue)
	}
	if r.PortKind == "port" && strings.TrimSpace(r.PortValue) != "" {
		port = strings.TrimSpace(r.PortValue)
	}
	sportKind := r.SportKind
	if sportKind == "" {
		sportKind = "any"
	}
	if sportKind == "port" && strings.TrimSpace(r.SportValue) != "" {
		sport = strings.TrimSpace(r.SportValue)
	}
	proto := r.Protocol
	if proto == "" || proto == "*" {
		proto = "any"
	}
	dir := r.Direction
	if dir == "" {
		dir = "in"
	}
	return strings.Join([]string{
		r.Action, dir, proto,
		r.SourceKind, src, r.DestKind, dst, r.PortKind, port, sportKind, sport,
		strings.TrimSpace(r.Interface),
	}, "|")
}

func normalizedToRule(n models.FWNormalizedRule, pri int) models.FWRule {
	raw := strings.TrimSpace(n.Raw)
	if raw == "" {
		raw = "imported"
	}
	r := models.FWRule{
		Name: importDisplayName(n, pri), Enabled: true, Priority: pri * 10,
		Action: n.Action, Direction: n.Direction, Protocol: n.Protocol,
		SourceKind: "any", DestKind: "any", PortKind: "any", SportKind: "any",
		Interface: n.Interface, Comment: n.Comment, ImportedRaw: raw,
	}
	if r.Action == "" {
		r.Action = "accept"
	}
	if r.Direction == "" {
		r.Direction = "in"
	}
	if r.Protocol == "" || r.Protocol == "*" {
		r.Protocol = "any"
	}
	if s := strings.TrimSpace(n.Source); s != "" && s != "*" && s != "any" {
		r.SourceKind, r.SourceValue = "cidr", s
	}
	if d := strings.TrimSpace(n.Destination); d != "" && d != "*" && d != "any" {
		r.DestKind, r.DestValue = "cidr", d
	}
	if p := strings.TrimSpace(n.DPort); p != "" && p != "*" && p != "any" {
		r.PortKind, r.PortValue = "port", p
	}
	if p := strings.TrimSpace(n.SPort); p != "" && p != "*" && p != "any" {
		r.SportKind, r.SportValue = "port", p
	}
	return r
}

func importDisplayName(n models.FWNormalizedRule, pri int) string {
	src := strings.TrimSpace(n.Source)
	if src == "" || src == "*" || src == "any" {
		src = "*"
	}
	port := strings.TrimSpace(n.DPort)
	if port == "" || port == "*" || port == "any" {
		port = "*"
	}
	proto := n.Protocol
	if proto == "" || proto == "*" {
		proto = "any"
	}
	dir := n.Direction
	if dir == "" {
		dir = "in"
	}
	name := fmt.Sprintf("%s %s %s %s", dir, proto, src, port)
	if len(name) > 80 {
		name = name[:80]
	}
	if strings.TrimSpace(name) == "" {
		return fmt.Sprintf("host-%d", pri)
	}
	return name
}

func (h *FirewallHandler) ListIPGroups(w http.ResponseWriter, r *http.Request) {
	items, err := h.Store.ListFWIPGroups(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	if items == nil {
		items = []models.FWIPGroup{}
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *FirewallHandler) CreateIPGroup(w http.ResponseWriter, r *http.Request) {
	var body models.FWIPGroup
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		WriteError(w, http.StatusBadRequest, "validation_failed", "name required")
		return
	}
	if err := validateCIDRs(body.Members); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	created, err := h.Store.CreateFWIPGroup(r.Context(), body)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	writeAudit(h.Store, r, "firewall.ip_group.create", "fw_ip_group", created.ID.String(), nil)
	WriteJSON(w, http.StatusCreated, created)
}

func (h *FirewallHandler) UpdateIPGroup(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid id")
		return
	}
	var body models.FWIPGroup
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	body.ID = id
	body.Name = strings.TrimSpace(body.Name)
	if err := validateCIDRs(body.Members); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	updated, err := h.Store.UpdateFWIPGroup(r.Context(), body)
	if err == db.ErrNotFound {
		WriteError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	writeAudit(h.Store, r, "firewall.ip_group.update", "fw_ip_group", id.String(), nil)
	WriteJSON(w, http.StatusOK, updated)
}

func (h *FirewallHandler) DeleteIPGroup(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid id")
		return
	}
	if err := h.Store.DeleteFWIPGroup(r.Context(), id); err == db.ErrNotFound {
		WriteError(w, http.StatusNotFound, "not_found", "not found")
		return
	} else if err != nil {
		WriteError(w, http.StatusConflict, "conflict", "group in use or delete failed")
		return
	}
	writeAudit(h.Store, r, "firewall.ip_group.delete", "fw_ip_group", id.String(), nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *FirewallHandler) ListPortGroups(w http.ResponseWriter, r *http.Request) {
	items, err := h.Store.ListFWPortGroups(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	if items == nil {
		items = []models.FWPortGroup{}
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *FirewallHandler) CreatePortGroup(w http.ResponseWriter, r *http.Request) {
	var body models.FWPortGroup
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		WriteError(w, http.StatusBadRequest, "validation_failed", "name required")
		return
	}
	if body.Protocol == "" {
		body.Protocol = "tcp"
	}
	if err := validatePorts(body.Ports); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	created, err := h.Store.CreateFWPortGroup(r.Context(), body)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	writeAudit(h.Store, r, "firewall.port_group.create", "fw_port_group", created.ID.String(), nil)
	WriteJSON(w, http.StatusCreated, created)
}

func (h *FirewallHandler) UpdatePortGroup(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid id")
		return
	}
	var body models.FWPortGroup
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	body.ID = id
	if err := validatePorts(body.Ports); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	updated, err := h.Store.UpdateFWPortGroup(r.Context(), body)
	if err == db.ErrNotFound {
		WriteError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	writeAudit(h.Store, r, "firewall.port_group.update", "fw_port_group", id.String(), nil)
	WriteJSON(w, http.StatusOK, updated)
}

func (h *FirewallHandler) DeletePortGroup(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid id")
		return
	}
	if err := h.Store.DeleteFWPortGroup(r.Context(), id); err == db.ErrNotFound {
		WriteError(w, http.StatusNotFound, "not_found", "not found")
		return
	} else if err != nil {
		WriteError(w, http.StatusConflict, "conflict", "group in use or delete failed")
		return
	}
	writeAudit(h.Store, r, "firewall.port_group.delete", "fw_port_group", id.String(), nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *FirewallHandler) ListRules(w http.ResponseWriter, r *http.Request) {
	_ = h.ensurePlatformDefaults(r.Context())
	items, err := h.Store.ListFWRules(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	if items == nil {
		items = []models.FWRule{}
	}
	for i := range items {
		items[i].Protected = isProtectedFWRuleName(items[i].Name)
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *FirewallHandler) CreateRule(w http.ResponseWriter, r *http.Request) {
	var body models.FWRule
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	if err := normalizeFWRule(&body); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	created, err := h.Store.CreateFWRule(r.Context(), body)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	writeAudit(h.Store, r, "firewall.rule.create", "fw_rule", created.ID.String(), nil)
	WriteJSON(w, http.StatusCreated, created)
}

func (h *FirewallHandler) UpdateRule(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid id")
		return
	}
	existing, err := h.Store.GetFWRule(r.Context(), id)
	if err == db.ErrNotFound {
		WriteError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "load failed")
		return
	}
	var body models.FWRule
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	body.ID = id
	lockProtectedFWRule(&existing, &body)
	if err := normalizeFWRule(&body); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	updated, err := h.Store.UpdateFWRule(r.Context(), body)
	if err == db.ErrNotFound {
		WriteError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	updated.Protected = isProtectedFWRuleName(updated.Name)
	writeAudit(h.Store, r, "firewall.rule.update", "fw_rule", id.String(), nil)
	WriteJSON(w, http.StatusOK, updated)
}

func (h *FirewallHandler) DeleteRule(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid id")
		return
	}
	existing, err := h.Store.GetFWRule(r.Context(), id)
	if err == db.ErrNotFound {
		WriteError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "load failed")
		return
	}
	if isProtectedFWRuleName(existing.Name) {
		WriteError(w, http.StatusConflict, "protected", "nsp-firewall-agent rule cannot be deleted (API↔agent)")
		return
	}
	if err := h.Store.DeleteFWRule(r.Context(), id); err == db.ErrNotFound {
		WriteError(w, http.StatusNotFound, "not_found", "not found")
		return
	} else if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "delete failed")
		return
	}
	writeAudit(h.Store, r, "firewall.rule.delete", "fw_rule", id.String(), nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type fwApplyBody struct {
	ManagementCIDRs   []string `json:"management_cidrs"`
	ManagementSSHPort string   `json:"management_ssh_port"`
}

type fwSettingsBody struct {
	ManagementCIDRs   []string `json:"management_cidrs"`
	ManagementSSHPort string   `json:"management_ssh_port"`
}

const (
	settingFWMgmtCIDRs = "fw_management_cidrs"
	settingFWSSHPort   = "fw_management_ssh_port"
)

func (h *FirewallHandler) GetSettings(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, h.loadFWSettings(r))
}

func (h *FirewallHandler) PutSettings(w http.ResponseWriter, r *http.Request) {
	var body fwSettingsBody
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	cidrs, port, err := normalizeFWSettings(body.ManagementCIDRs, body.ManagementSSHPort)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	if err := h.saveFWSettings(r, cidrs, port); err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "save failed")
		return
	}
	writeAudit(h.Store, r, "firewall.settings", "platform_settings", settingFWMgmtCIDRs, map[string]any{
		"management_cidrs": cidrs, "management_ssh_port": port,
	})
	WriteJSON(w, http.StatusOK, fwSettingsBody{ManagementCIDRs: cidrs, ManagementSSHPort: port})
}

func (h *FirewallHandler) loadFWSettings(r *http.Request) fwSettingsBody {
	raw, _ := h.Store.GetSetting(r.Context(), settingFWMgmtCIDRs)
	port, _ := h.Store.GetSetting(r.Context(), settingFWSSHPort)
	cidrs, sshPort, _ := normalizeFWSettings(parseStoredCIDRs(raw), port)
	return fwSettingsBody{ManagementCIDRs: cidrs, ManagementSSHPort: sshPort}
}

func (h *FirewallHandler) saveFWSettings(r *http.Request, cidrs []string, port string) error {
	if err := h.Store.SetSetting(r.Context(), settingFWMgmtCIDRs, strings.Join(cidrs, "\n")); err != nil {
		return err
	}
	return h.Store.SetSetting(r.Context(), settingFWSSHPort, port)
}

func parseStoredCIDRs(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
}

func normalizeFWSettings(cidrs []string, port string) ([]string, string, error) {
	port = strings.TrimSpace(port)
	if port == "" {
		port = "22"
	}
	if _, err := strconv.Atoi(port); err != nil {
		return nil, "", fmt.Errorf("invalid management_ssh_port")
	}
	p, _ := strconv.Atoi(port)
	if p < 1 || p > 65535 {
		return nil, "", fmt.Errorf("invalid management_ssh_port")
	}
	var out []string
	seen := map[string]struct{}{}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if ip := net.ParseIP(c); ip != nil {
			if ip.To4() != nil {
				c = ip.To4().String() + "/32"
			} else {
				c = ip.String() + "/128"
			}
		} else if _, _, err := net.ParseCIDR(c); err != nil {
			return nil, "", fmt.Errorf("invalid management CIDR %q", c)
		}
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	return out, port, nil
}

func (h *FirewallHandler) Validate(w http.ResponseWriter, r *http.Request) {
	h.runAgent(w, r, false)
}

func (h *FirewallHandler) Apply(w http.ResponseWriter, r *http.Request) {
	h.runAgent(w, r, true)
}

func (h *FirewallHandler) resolveMgmt(r *http.Request, body fwApplyBody, persist bool) (cidrs []string, port string, err error) {
	cidrs, port, err = normalizeFWSettings(body.ManagementCIDRs, body.ManagementSSHPort)
	if err != nil {
		return nil, "", err
	}
	if len(body.ManagementCIDRs) == 0 && strings.TrimSpace(body.ManagementSSHPort) == "" {
		saved := h.loadFWSettings(r)
		return saved.ManagementCIDRs, saved.ManagementSSHPort, nil
	}
	if persist {
		if err := h.saveFWSettings(r, cidrs, port); err != nil {
			return nil, "", fmt.Errorf("save settings: %w", err)
		}
	}
	return cidrs, port, nil
}

func (h *FirewallHandler) runAgent(w http.ResponseWriter, r *http.Request, apply bool) {
	if h.Agent == nil {
		WriteError(w, http.StatusServiceUnavailable, "unavailable", "firewall agent not configured")
		return
	}
	var body fwApplyBody
	if r.Body != nil && r.ContentLength != 0 {
		_ = DecodeJSON(r, &body)
	}
	cidrs, port, err := h.resolveMgmt(r, body, true)
	if err != nil {
		code := http.StatusBadRequest
		key := "validation_failed"
		if strings.Contains(err.Error(), "save") {
			code, key = http.StatusInternalServerError, "internal"
		}
		WriteError(w, code, key, err.Error())
		return
	}
	norms, err := h.expandDesired(r)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	req := fwagent.ApplyReq{
		Rules: norms, ManagementCIDRs: cidrs, ManagementSSHPort: port,
	}
	if apply {
		out, err := h.Agent.Apply(r.Context(), req)
		if err != nil {
			WriteError(w, http.StatusBadGateway, "apply_failed", err.Error())
			return
		}
		if raw, ok := out["snapshot_path"].(string); ok && raw != "" {
			backend, _ := out["backend"].(string)
			_, _ = h.Store.InsertFWSnapshot(r.Context(), backend, "last-good", raw)
		}
		writeAudit(h.Store, r, "firewall.apply", "firewall", "", map[string]any{"rules": len(norms)})
		WriteJSON(w, http.StatusOK, out)
		return
	}
	out, err := h.Agent.Validate(r.Context(), req)
	if err != nil {
		WriteError(w, http.StatusBadGateway, "validation_failed", err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, out)
}

func (h *FirewallHandler) Rollback(w http.ResponseWriter, r *http.Request) {
	if h.Agent == nil {
		WriteError(w, http.StatusServiceUnavailable, "unavailable", "firewall agent not configured")
		return
	}
	out, err := h.Agent.Rollback(r.Context())
	if err != nil {
		WriteError(w, http.StatusBadGateway, "rollback_failed", err.Error())
		return
	}
	writeAudit(h.Store, r, "firewall.rollback", "firewall", "", nil)
	WriteJSON(w, http.StatusOK, out)
}

// Stop / Start / Restart / Reload — NSP policy lifecycle (REQ-FW-009).
func (h *FirewallHandler) Stop(w http.ResponseWriter, r *http.Request) {
	if h.Agent == nil {
		WriteError(w, http.StatusServiceUnavailable, "unavailable", "firewall agent not configured")
		return
	}
	out, err := h.Agent.Stop(r.Context())
	if err != nil {
		WriteError(w, http.StatusBadGateway, "stop_failed", err.Error())
		return
	}
	writeAudit(h.Store, r, "firewall.stop", "firewall", "", nil)
	WriteJSON(w, http.StatusOK, out)
}

func (h *FirewallHandler) Start(w http.ResponseWriter, r *http.Request) {
	h.runLifecycle(w, r, "start")
}

func (h *FirewallHandler) Restart(w http.ResponseWriter, r *http.Request) {
	h.runLifecycle(w, r, "restart")
}

func (h *FirewallHandler) Reload(w http.ResponseWriter, r *http.Request) {
	h.runLifecycle(w, r, "reload")
}

func (h *FirewallHandler) runLifecycle(w http.ResponseWriter, r *http.Request, action string) {
	if h.Agent == nil {
		WriteError(w, http.StatusServiceUnavailable, "unavailable", "firewall agent not configured")
		return
	}
	var body fwApplyBody
	if r.Body != nil && r.ContentLength != 0 {
		_ = DecodeJSON(r, &body)
	}
	cidrs, port, err := h.resolveMgmt(r, body, true)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	norms, err := h.expandDesired(r)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	req := fwagent.ApplyReq{
		Rules: norms, ManagementCIDRs: cidrs, ManagementSSHPort: port,
	}
	var out map[string]any
	switch action {
	case "start":
		out, err = h.Agent.Start(r.Context(), req)
	case "restart":
		out, err = h.Agent.Restart(r.Context(), req)
	case "reload":
		out, err = h.Agent.Reload(r.Context(), req)
	default:
		WriteError(w, http.StatusBadRequest, "invalid", "unknown action")
		return
	}
	if err != nil {
		WriteError(w, http.StatusBadGateway, action+"_failed", err.Error())
		return
	}
	writeAudit(h.Store, r, "firewall."+action, "firewall", "", map[string]any{"rules": len(norms)})
	WriteJSON(w, http.StatusOK, out)
}

func (h *FirewallHandler) expandDesired(r *http.Request) ([]models.FWNormalizedRule, error) {
	rules, err := h.Store.ListFWRules(r.Context())
	if err != nil {
		return nil, err
	}
	ips, err := h.Store.ListFWIPGroups(r.Context())
	if err != nil {
		return nil, err
	}
	ports, err := h.Store.ListFWPortGroups(r.Context())
	if err != nil {
		return nil, err
	}
	ipByID := map[uuid.UUID]models.FWIPGroup{}
	for _, g := range ips {
		ipByID[g.ID] = g
	}
	portByID := map[uuid.UUID]models.FWPortGroup{}
	for _, g := range ports {
		portByID[g.ID] = g
	}
	var out []models.FWNormalizedRule
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		expanded, err := expandRule(rule, ipByID, portByID)
		if err != nil {
			return nil, err
		}
		out = append(out, expanded...)
	}
	return out, nil
}

func expandRule(rule models.FWRule, ips map[uuid.UUID]models.FWIPGroup, ports map[uuid.UUID]models.FWPortGroup) ([]models.FWNormalizedRule, error) {
	sources, err := resolveAddrs(rule.SourceKind, rule.SourceValue, rule.SourceGroupID, ips)
	if err != nil {
		return nil, err
	}
	dests, err := resolveAddrs(rule.DestKind, rule.DestValue, rule.DestGroupID, ips)
	if err != nil {
		return nil, err
	}
	dports, err := resolvePorts(rule.PortKind, rule.PortValue, rule.PortGroupID, ports)
	if err != nil {
		return nil, err
	}
	sports, err := resolvePorts(rule.SportKind, rule.SportValue, rule.SportGroupID, ports)
	if err != nil {
		return nil, err
	}
	var out []models.FWNormalizedRule
	for _, s := range sources {
		for _, d := range dests {
			for _, p := range dports {
				for _, sp := range sports {
					out = append(out, models.FWNormalizedRule{
						Action: rule.Action, Direction: rule.Direction, Protocol: rule.Protocol,
						Source: s, Destination: d, DPort: p, SPort: sp, Interface: rule.Interface, Comment: rule.Comment,
					})
				}
			}
		}
	}
	return out, nil
}

func resolveAddrs(kind, value string, gid *uuid.UUID, ips map[uuid.UUID]models.FWIPGroup) ([]string, error) {
	switch kind {
	case "", "any":
		return []string{"*"}, nil
	case "cidr":
		if err := validateCIDRs([]string{value}); err != nil {
			return nil, err
		}
		return []string{value}, nil
	case "group":
		if gid == nil {
			return nil, fmt.Errorf("source/dest group required")
		}
		g, ok := ips[*gid]
		if !ok {
			return nil, fmt.Errorf("unknown ip group")
		}
		if len(g.Members) == 0 {
			return nil, fmt.Errorf("ip group %s empty", g.Name)
		}
		return g.Members, nil
	default:
		return nil, fmt.Errorf("invalid address kind")
	}
}

func resolvePorts(kind, value string, gid *uuid.UUID, ports map[uuid.UUID]models.FWPortGroup) ([]string, error) {
	switch kind {
	case "", "any":
		return []string{"*"}, nil
	case "port":
		if err := validatePorts([]string{value}); err != nil {
			return nil, err
		}
		return []string{value}, nil
	case "group":
		if gid == nil {
			return nil, fmt.Errorf("port group required")
		}
		g, ok := ports[*gid]
		if !ok {
			return nil, fmt.Errorf("unknown port group")
		}
		if len(g.Ports) == 0 {
			return nil, fmt.Errorf("port group %s empty", g.Name)
		}
		return g.Ports, nil
	default:
		return nil, fmt.Errorf("invalid port kind")
	}
}

func normalizeFWRule(r *models.FWRule) error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Action != "accept" && r.Action != "drop" && r.Action != "reject" {
		return fmt.Errorf("invalid action")
	}
	if r.Direction == "" {
		r.Direction = "in"
	}
	if r.Protocol == "" {
		r.Protocol = "any"
	}
	if r.SourceKind == "" {
		r.SourceKind = "any"
	}
	if r.DestKind == "" {
		r.DestKind = "any"
	}
	if r.PortKind == "" {
		r.PortKind = "any"
	}
	if r.SportKind == "" {
		r.SportKind = "any"
	}
	if r.Priority == 0 {
		r.Priority = 100
	}
	return nil
}

func validateCIDRs(members []string) error {
	for _, m := range members {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		if ip := net.ParseIP(m); ip != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(m); err != nil {
			return fmt.Errorf("invalid IP/CIDR %q", m)
		}
	}
	return nil
}

func validatePorts(ports []string) error {
	for _, p := range ports {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		parts := strings.Split(p, "-")
		a, err := strconv.Atoi(parts[0])
		if err != nil || a < 1 || a > 65535 {
			return fmt.Errorf("invalid port %q", p)
		}
		if len(parts) == 2 {
			b, err := strconv.Atoi(parts[1])
			if err != nil || b < 1 || b > 65535 || b < a {
				return fmt.Errorf("invalid port range %q", p)
			}
		} else if len(parts) != 1 {
			return fmt.Errorf("invalid port %q", p)
		}
	}
	return nil
}
