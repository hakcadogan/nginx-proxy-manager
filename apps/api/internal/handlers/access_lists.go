package handlers

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/db"
	"github.com/nginx-proxy-waf/api/internal/models"
	"github.com/nginx-proxy-waf/api/internal/nginxcfg"
)

type AccessListHandler struct {
	Store     *db.Store
	ApplyHook func(ctx context.Context) error
}

type accessListReq struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	MatchSource string                 `json:"match_source"`
	Enabled     *bool                  `json:"enabled"`
	Items       []models.AccessListItem `json:"items"`
}

func normalizeAccessListReq(req *accessListReq) (models.AccessList, error) {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	src := strings.ToLower(strings.TrimSpace(req.MatchSource))
	if src == "" {
		src = "client"
	}
	items := req.Items
	if items == nil {
		items = []models.AccessListItem{}
	}
	normalized := make([]models.AccessListItem, 0, len(items))
	for i, it := range items {
		normalized = append(normalized, models.AccessListItem{
			Directive: strings.ToLower(strings.TrimSpace(it.Directive)),
			Value:     strings.TrimSpace(it.Value),
			SortOrder: i,
		})
	}
	a := models.AccessList{
		Name:        strings.TrimSpace(req.Name),
		Description: strings.TrimSpace(req.Description),
		MatchSource: src,
		Enabled:     enabled,
		Items:       normalized,
	}
	if err := nginxcfg.ValidateAccessList(a); err != nil {
		return a, err
	}
	return a, nil
}

func (h *AccessListHandler) apply(ctx context.Context) {
	if h.ApplyHook != nil {
		_ = h.ApplyHook(ctx)
	}
}

func (h *AccessListHandler) List(w http.ResponseWriter, r *http.Request) {
	items, err := h.Store.ListAccessLists(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	trusted, _ := h.Store.GetSetting(r.Context(), "trusted_proxies")
	WriteJSON(w, http.StatusOK, map[string]any{
		"items":               items,
		"trusted_proxies_set": strings.TrimSpace(trusted) != "",
		"note":                "peer match_source uses $realip_remote_addr (Cloudflare edge); set trusted_proxies to Cloudflare CIDRs",
	})
}

func (h *AccessListHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid id")
		return
	}
	item, err := h.Store.GetAccessList(r.Context(), id)
	if errors.Is(err, db.ErrNotFound) {
		WriteError(w, http.StatusNotFound, "not_found", "access list not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "get failed")
		return
	}
	WriteJSON(w, http.StatusOK, item)
}

func (h *AccessListHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req accessListReq
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	a, err := normalizeAccessListReq(&req)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	created, err := h.Store.CreateAccessList(r.Context(), a)
	if err != nil {
		WriteError(w, http.StatusConflict, "conflict", "could not create access list")
		return
	}
	writeAudit(h.Store, r, "access_list.create", "access_list", created.ID.String(), map[string]any{
		"name": created.Name, "match_source": created.MatchSource, "items": len(created.Items),
	})
	h.apply(r.Context())
	WriteJSON(w, http.StatusCreated, created)
}

func (h *AccessListHandler) Update(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid id")
		return
	}
	var req accessListReq
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid json")
		return
	}
	a, err := normalizeAccessListReq(&req)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	a.ID = id
	updated, err := h.Store.UpdateAccessList(r.Context(), a)
	if errors.Is(err, db.ErrNotFound) {
		WriteError(w, http.StatusNotFound, "not_found", "access list not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusConflict, "conflict", "update failed")
		return
	}
	writeAudit(h.Store, r, "access_list.update", "access_list", updated.ID.String(), map[string]any{
		"name": updated.Name, "match_source": updated.MatchSource, "items": len(updated.Items),
	})
	h.apply(r.Context())
	WriteJSON(w, http.StatusOK, updated)
}

func (h *AccessListHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "validation_failed", "invalid id")
		return
	}
	if err := h.Store.DeleteAccessList(r.Context(), id); errors.Is(err, db.ErrNotFound) {
		WriteError(w, http.StatusNotFound, "not_found", "access list not found")
		return
	} else if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "delete failed")
		return
	}
	writeAudit(h.Store, r, "access_list.delete", "access_list", id.String(), nil)
	h.apply(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

func (h *AccessListHandler) CloudflarePreset(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]any{
		"name":         "cloudflare-only",
		"description":  "Allow only Cloudflare edge networks (peer IP)",
		"match_source": "peer",
		"enabled":      true,
		"items":        nginxcfg.CloudflareAccessListPreset(),
		"source":       "https://www.cloudflare.com/ips/",
		"reviewed":     "2026-03-10",
		"hint":         "Assign to hosts; set trusted_proxies to the same Cloudflare CIDRs so $remote_addr is the visitor while peer ACL checks the edge.",
	})
}
