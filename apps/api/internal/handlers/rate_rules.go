package handlers

import (
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/db"
	"github.com/nginx-proxy-waf/api/internal/models"
	"github.com/nginx-proxy-waf/api/internal/nginxcfg"
)

type rateRuleReq struct {
	Name              string   `json:"name"`
	Enabled           *bool    `json:"enabled"`
	HostID            *string  `json:"host_id"`
	PathPrefix        string   `json:"path_prefix"`
	Methods           []string `json:"methods"`
	Characteristic    string   `json:"characteristic"`
	HeaderName        string   `json:"header_name"`
	RequestsPerPeriod int      `json:"requests_per_period"`
	PeriodSeconds     int      `json:"period_seconds"`
	DurationSeconds   int      `json:"duration_seconds"`
}

func rateRuleFromReq(req rateRuleReq) (models.RateLimitRule, error) {
	rule := models.RateLimitRule{
		Name: req.Name, Enabled: true, PathPrefix: req.PathPrefix, Methods: req.Methods,
		Characteristic: req.Characteristic, HeaderName: req.HeaderName,
		RequestsPerPeriod: req.RequestsPerPeriod, PeriodSeconds: req.PeriodSeconds,
		DurationSeconds: req.DurationSeconds,
	}
	if req.Enabled != nil {
		rule.Enabled = *req.Enabled
	}
	if req.PeriodSeconds == 0 {
		rule.PeriodSeconds = 60
	}
	if req.DurationSeconds == 0 {
		rule.DurationSeconds = 60
	}
	if req.HostID != nil {
		host := strings.TrimSpace(*req.HostID)
		if host != "" {
			id, err := uuid.Parse(host)
			if err != nil {
				return rule, errors.New("invalid host_id")
			}
			rule.HostID = &id
		}
	}
	return nginxcfg.NormalizeRateRule(rule)
}

func (h *MiscHandler) ListRateRules(w http.ResponseWriter, r *http.Request) {
	items, err := h.Store.ListRateRules(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	if items == nil {
		items = []models.RateLimitRule{}
	}
	trusted, _ := h.Store.GetSetting(r.Context(), "trusted_proxies")
	WriteJSON(w, http.StatusOK, map[string]any{
		"items":          items,
		"ip_rate_active": strings.TrimSpace(trusted) != "",
	})
}

func (h *MiscHandler) CreateRateRule(w http.ResponseWriter, r *http.Request) {
	var req rateRuleReq
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	rule, err := rateRuleFromReq(req)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	n, err := h.Store.CountRateRules(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "count failed")
		return
	}
	if n >= 40 {
		WriteError(w, http.StatusBadRequest, "validation_failed", "rate rule max 40")
		return
	}
	if rule.HostID != nil {
		if _, err := h.Store.GetHost(r.Context(), *rule.HostID); err != nil {
			WriteError(w, http.StatusBadRequest, "validation_failed", "host not found")
			return
		}
	}
	created, err := h.Store.CreateRateRule(r.Context(), rule)
	if err != nil {
		WriteError(w, http.StatusConflict, "conflict", "could not create rule")
		return
	}
	writeAudit(h.Store, r, "rate.rule.create", "rate_limit_rule", created.ID.String(), map[string]string{"name": created.Name})
	WriteJSON(w, http.StatusCreated, created)
}

func (h *MiscHandler) UpdateRateRule(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid id")
		return
	}
	var req rateRuleReq
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	rule, err := rateRuleFromReq(req)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	rule.ID = id
	if rule.HostID != nil {
		if _, err := h.Store.GetHost(r.Context(), *rule.HostID); err != nil {
			WriteError(w, http.StatusBadRequest, "validation_failed", "host not found")
			return
		}
	}
	updated, err := h.Store.UpdateRateRule(r.Context(), rule)
	if errors.Is(err, db.ErrNotFound) {
		WriteError(w, http.StatusNotFound, "not_found", "rule not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusConflict, "conflict", "update failed")
		return
	}
	writeAudit(h.Store, r, "rate.rule.update", "rate_limit_rule", id.String(), map[string]string{"name": updated.Name})
	WriteJSON(w, http.StatusOK, updated)
}

func (h *MiscHandler) DeleteRateRule(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid id")
		return
	}
	if err := h.Store.DeleteRateRule(r.Context(), id); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			WriteError(w, http.StatusNotFound, "not_found", "rule not found")
			return
		}
		WriteError(w, http.StatusInternalServerError, "internal", "delete failed")
		return
	}
	writeAudit(h.Store, r, "rate.rule.delete", "rate_limit_rule", id.String(), nil)
	WriteJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
