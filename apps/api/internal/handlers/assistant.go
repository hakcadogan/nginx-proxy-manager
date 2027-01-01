package handlers

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/assistant"
	"github.com/nginx-proxy-waf/api/internal/config"
	"github.com/nginx-proxy-waf/api/internal/dashstats"
	"github.com/nginx-proxy-waf/api/internal/db"
	"github.com/nginx-proxy-waf/api/internal/middleware"
	"github.com/nginx-proxy-waf/api/internal/models"
	"github.com/redis/go-redis/v9"
)

const (
	settingAssistantEnabled = "assistant_enabled"
	settingAssistantBaseURL = "assistant_base_url"
	settingAssistantModel   = "assistant_model"
	settingAssistantContext = "assistant_context"
	assistantHourlyLimit    = 30
	assistantDailyLimit     = 120
)

// AssistantHandler serves the read-only panel assistant (REQ-AI-001..006, REQ-API-017).
type AssistantHandler struct {
	Store  *db.Store
	Cfg    config.Config
	RDB    *redis.Client
	LogDir string
}

func (h *AssistantHandler) key() string {
	return assistant.LoadKey(h.Cfg.AssistantKeyFile, h.Cfg.AssistantAPIKey)
}

func (h *AssistantHandler) loadSettings(ctx context.Context) assistant.Settings {
	enabled, _ := h.Store.GetSetting(ctx, settingAssistantEnabled)
	base, _ := h.Store.GetSetting(ctx, settingAssistantBaseURL)
	model, _ := h.Store.GetSetting(ctx, settingAssistantModel)
	level, _ := h.Store.GetSetting(ctx, settingAssistantContext)
	s, err := assistant.NormalizeSettings(assistant.Settings{
		Enabled: enabled == "true",
		BaseURL: base,
		Model:   model,
		Context: level,
	})
	if err != nil {
		return assistant.Settings{Context: assistant.ContextCounts}
	}
	return s
}

func (h *AssistantHandler) publicSettings(ctx context.Context) map[string]any {
	s := h.loadSettings(ctx)
	return map[string]any{
		"enabled":        s.Enabled,
		"base_url":       s.BaseURL,
		"model":          s.Model,
		"context":        s.Context,
		"key_configured": h.key() != "",
	}
}

// Status tells the panel whether chat may be offered.
func (h *AssistantHandler) Status(w http.ResponseWriter, r *http.Request) {
	s := h.loadSettings(r.Context())
	WriteJSON(w, http.StatusOK, map[string]any{
		"enabled":    s.Enabled,
		"configured": s.Enabled && s.BaseURL != "" && s.Model != "" && h.key() != "",
	})
}

// GetSettings returns assistant settings without the API key (REQ-OPS-011).
func (h *AssistantHandler) GetSettings(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, h.publicSettings(r.Context()))
}

// PutSettings stores non-secret settings and, when provided, the API key file.
func (h *AssistantHandler) PutSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool   `json:"enabled"`
		BaseURL string `json:"base_url"`
		Model   string `json:"model"`
		Context string `json:"context"`
		APIKey  string `json:"api_key"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	next, err := assistant.NormalizeSettings(assistant.Settings{
		Enabled: body.Enabled,
		BaseURL: body.BaseURL,
		Model:   body.Model,
		Context: body.Context,
	})
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	if next.Enabled && (next.BaseURL == "" || next.Model == "") {
		WriteError(w, http.StatusBadRequest, "validation_failed", "base_url and model are required when enabled")
		return
	}
	keyUpdated := false
	if strings.TrimSpace(body.APIKey) != "" {
		if err := assistant.SaveKey(h.Cfg.AssistantKeyFile, body.APIKey); err != nil {
			WriteError(w, http.StatusInternalServerError, "internal", "api key could not be stored")
			return
		}
		keyUpdated = true
	}
	if next.Enabled && h.key() == "" {
		WriteError(w, http.StatusBadRequest, "validation_failed", "api key is required when enabled")
		return
	}
	ctx := r.Context()
	for _, pair := range [][2]string{
		{settingAssistantEnabled, fmt.Sprintf("%t", next.Enabled)},
		{settingAssistantBaseURL, next.BaseURL},
		{settingAssistantModel, next.Model},
		{settingAssistantContext, next.Context},
	} {
		if err := h.Store.SetSetting(ctx, pair[0], pair[1]); err != nil {
			WriteError(w, http.StatusInternalServerError, "internal", "assistant settings could not be stored")
			return
		}
	}
	writeAudit(h.Store, r, "assistant.settings", "platform_settings", "assistant", map[string]any{
		"enabled": next.Enabled, "base_url": next.BaseURL, "model": next.Model,
		"context": next.Context, "key_updated": keyUpdated,
	})
	WriteJSON(w, http.StatusOK, h.publicSettings(ctx))
}

// Chat answers from allowlisted read context. It never applies changes (REQ-AI-005).
func (h *AssistantHandler) Chat(w http.ResponseWriter, r *http.Request) {
	sess, ok := middleware.SessionFrom(r.Context())
	if !ok {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	settings := h.loadSettings(r.Context())
	if !settings.Enabled {
		WriteError(w, http.StatusConflict, "assistant_disabled", "assistant is disabled")
		return
	}
	key := h.key()
	if settings.BaseURL == "" || settings.Model == "" || key == "" {
		WriteError(w, http.StatusConflict, "assistant_not_configured", "assistant is not configured")
		return
	}
	var body struct {
		Message string `json:"message"`
		Lang    string `json:"lang"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	msg := strings.TrimSpace(body.Message)
	if msg == "" || len(msg) > assistant.MaxMessage {
		WriteError(w, http.StatusBadRequest, "validation_failed", "message length is invalid")
		return
	}
	if err := h.takeQuota(r.Context(), sess.UserID); err != nil {
		if err.Error() == "quota" {
			w.Header().Set("Retry-After", "3600")
			WriteError(w, http.StatusTooManyRequests, "rate_limited", "assistant quota exceeded")
			return
		}
		WriteError(w, http.StatusInternalServerError, "internal", "assistant quota failed")
		return
	}
	tools, ctxObj, err := h.buildContext(r.Context(), sess.Role, settings.Context)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "assistant context failed")
		return
	}
	safeCtx, err := assistant.SanitizeContext(ctxObj)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "assistant context failed")
		return
	}
	lang := "tr"
	if body.Lang == "en" {
		lang = "en"
	}
	userPrompt := "Bağlam:\n" + safeCtx + "\n\nSoru:\n" + assistant.RedactText(msg)
	callCtx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	raw, err := assistant.Complete(callCtx, settings.BaseURL, settings.Model, key, assistant.SystemPrompt(lang), userPrompt)
	if err != nil {
		WriteError(w, http.StatusBadGateway, "assistant_upstream", "model request failed")
		return
	}
	reply := assistant.ParseReply(raw)
	if sess.Role != models.RoleAdmin && reply.Draft != nil && reply.Draft.Kind == "firewall_rule" {
		reply.Draft = nil
	}
	writeAudit(h.Store, r, "assistant.chat", "assistant", sess.UserID.String(), map[string]any{
		"tools": tools, "draft": reply.Draft != nil, "message_len": len(msg),
	})
	WriteJSON(w, http.StatusOK, map[string]any{
		"answer":  reply.Answer,
		"sources": tools,
		"draft":   reply.Draft,
	})
}

func (h *AssistantHandler) takeQuota(ctx context.Context, userID uuid.UUID) error {
	if h.RDB == nil {
		return fmt.Errorf("quota store unavailable")
	}
	now := time.Now().UTC()
	hourKey := fmt.Sprintf("assistant:quota:%s:%s", userID, now.Format("2006010215"))
	dayKey := fmt.Sprintf("assistant:quota:%s:%s", userID, now.Format("20060102"))
	hour, err := h.RDB.Incr(ctx, hourKey).Result()
	if err != nil {
		return err
	}
	if hour == 1 {
		_ = h.RDB.Expire(ctx, hourKey, 2*time.Hour).Err()
	}
	day, err := h.RDB.Incr(ctx, dayKey).Result()
	if err != nil {
		return err
	}
	if day == 1 {
		_ = h.RDB.Expire(ctx, dayKey, 48*time.Hour).Err()
	}
	if hour > assistantHourlyLimit || day > assistantDailyLimit {
		return fmt.Errorf("quota")
	}
	return nil
}

func (h *AssistantHandler) logsRoot() string {
	if h.LogDir != "" {
		return h.LogDir
	}
	return "/data/logs"
}

func (h *AssistantHandler) buildContext(ctx context.Context, role models.Role, level string) ([]string, map[string]any, error) {
	tools := []string{"dashboard", "config"}
	hosts, err := h.Store.ListAllActiveHosts(ctx)
	if err != nil {
		return nil, nil, err
	}
	enabled := 0
	hostRows := make([]map[string]any, 0, len(hosts))
	for _, host := range hosts {
		if host.Enabled {
			enabled++
		}
		if level == assistant.ContextMasked {
			hostRows = append(hostRows, map[string]any{
				"domain": host.PrimaryDomain, "enabled": host.Enabled,
				"upstream": fmt.Sprintf("%s://%s:%d", host.UpstreamScheme, host.UpstreamHost, host.UpstreamPort),
			})
		}
	}
	cfgStatus := "none"
	cfgVersion := 0
	if cfg, err := h.Store.LatestAppliedConfig(ctx); err == nil {
		cfgStatus = cfg.Status
		cfgVersion = cfg.Version
	}
	stats, err := dashstats.ScanAccess(h.logsRoot(), time.Now().UTC())
	if err != nil {
		return nil, nil, err
	}
	out := map[string]any{
		"hosts_total":    len(hosts),
		"hosts_enabled":  enabled,
		"config_status":  cfgStatus,
		"config_version": cfgVersion,
		"requests_24h":   stats.Totals.Requests,
		"status_2xx":     stats.Totals.S2,
		"status_3xx":     stats.Totals.S3,
		"status_4xx":     stats.Totals.S4,
		"status_5xx":     stats.Totals.S5,
	}
	if level == assistant.ContextMasked {
		tools = append(tools, "hosts", "events")
		out["hosts"] = hostRows
		events, err := h.Store.ListSecurityEventsFiltered(ctx, "", 8, 0)
		if err != nil {
			return nil, nil, err
		}
		rows := make([]map[string]any, 0, len(events))
		for _, ev := range events {
			rows = append(rows, map[string]any{
				"source": ev.Source, "domain": ev.Domain, "rule_id": ev.RuleID,
				"severity": ev.Severity, "message": ev.Message, "uri": ev.URI,
				"method": ev.Method, "payload_summary": ev.PayloadSummary,
				"created_at": ev.CreatedAt.UTC().Format(time.RFC3339),
			})
		}
		out["events"] = rows
	}
	if role == models.RoleAdmin {
		rules, err := h.Store.ListFWRules(ctx)
		if err != nil {
			return nil, nil, err
		}
		tools = append(tools, "firewall")
		if level == assistant.ContextMasked {
			fw := make([]map[string]any, 0, len(rules))
			for _, rule := range rules {
				fw = append(fw, map[string]any{
					"name": rule.Name, "enabled": rule.Enabled, "priority": rule.Priority,
					"action": rule.Action, "direction": rule.Direction, "protocol": rule.Protocol,
					"source": rule.SourceValue, "dest": rule.DestValue,
					"port": rule.PortValue, "sport": rule.SportValue,
				})
			}
			out["firewall_rules"] = fw
		} else {
			out["firewall_rule_count"] = len(rules)
		}
	}
	return tools, out, nil
}
