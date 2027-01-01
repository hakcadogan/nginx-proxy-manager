package handlers

import (
	"net/http"
	"os"
	"time"

	"github.com/nginx-proxy-waf/api/internal/dashstats"
	"github.com/nginx-proxy-waf/api/internal/db"
	"github.com/nginx-proxy-waf/api/internal/metrics"
	"github.com/nginx-proxy-waf/api/internal/models"
)

// DashboardHandler — KPI summary for UI (REQ-UI-010, REQ-LB-012, REQ-OBS-007).
type DashboardHandler struct {
	Store  *db.Store
	LogDir string
}

func (h *DashboardHandler) logsRoot() string {
	if h.LogDir != "" {
		return h.LogDir
	}
	if v := os.Getenv("LOGS_DIR"); v != "" {
		return v
	}
	return "/data/logs"
}

func (h *DashboardHandler) Summary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hosts, _ := h.Store.ListAllActiveHosts(ctx)
	enabled := 0
	for _, host := range hosts {
		if host.Enabled {
			enabled++
		}
	}
	ups, _ := h.Store.ListUpstreams(ctx)
	activeMembers, downMembers := 0, 0
	for _, u := range ups {
		upN, downN := memberStats(u)
		activeMembers += upN
		downMembers += downN
		metrics.UpstreamMembers.WithLabelValues(u.Name, "up").Set(float64(upN))
		metrics.UpstreamMembers.WithLabelValues(u.Name, "down").Set(float64(downN))
	}
	certs, _ := h.Store.ListCertificates(ctx)
	expiring := 0
	for _, c := range certs {
		if c.DaysRemaining != nil {
			metrics.CertExpiryDays.WithLabelValues(c.Name, c.ID.String()).Set(float64(*c.DaysRemaining))
			if *c.DaysRemaining <= 30 {
				expiring++
				if *c.DaysRemaining <= 14 {
					metrics.AlertsFired.WithLabelValues("cert_expiry").Inc()
				}
			}
		}
	}
	cfg, err := h.Store.LatestAppliedConfig(ctx)
	cfgStatus := "none"
	cfgVersion := 0
	if err == nil {
		cfgStatus = cfg.Status
		cfgVersion = cfg.Version
	}
	users, _ := h.Store.ListUsers(ctx)
	WriteJSON(w, http.StatusOK, map[string]any{
		"hosts_total":        len(hosts),
		"hosts_enabled":      enabled,
		"upstreams":          len(ups),
		"members_up":         activeMembers,
		"members_down":       downMembers,
		"certificates":       len(certs),
		"certs_expiring_30d": expiring,
		"config_status":      cfgStatus,
		"config_version":     cfgVersion,
		"users":              len(users),
		"generated_at":       time.Now().UTC().Format(time.RFC3339),
	})
}

// Stats returns the last 24 hours of access and security-event series (REQ-UI-010).
func (h *DashboardHandler) Stats(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	access, err := dashstats.ScanAccess(h.logsRoot(), now)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "log stats failed")
		return
	}
	start := now.Add(-dashstats.WindowHours * time.Hour).Truncate(time.Hour)
	type eventPoint struct {
		T        time.Time `json:"t"`
		WAF      int       `json:"waf"`
		CrowdSec int       `json:"crowdsec"`
	}
	events := make([]eventPoint, 0, dashstats.WindowHours+1)
	index := map[int64]int{}
	for i := 0; i <= dashstats.WindowHours; i++ {
		t := start.Add(time.Duration(i) * time.Hour)
		index[t.Unix()] = len(events)
		events = append(events, eventPoint{T: t})
	}
	rows, err := h.Store.CountSecurityEventsByHour(r.Context(), start)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal", "event stats failed")
		return
	}
	eventTotal := 0
	for _, row := range rows {
		i, ok := index[row.Hour.UTC().Truncate(time.Hour).Unix()]
		if !ok {
			continue
		}
		switch row.Source {
		case "crowdsec":
			events[i].CrowdSec += row.Count
		default:
			events[i].WAF += row.Count
		}
		eventTotal += row.Count
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"window_hours": dashstats.WindowHours,
		"requests":     access.Hours,
		"events":       events,
		"totals": map[string]any{
			"requests": access.Totals.Requests,
			"s2":       access.Totals.S2,
			"s3":       access.Totals.S3,
			"s4":       access.Totals.S4,
			"s5":       access.Totals.S5,
			"events":   eventTotal,
		},
		"generated_at": now.Format(time.RFC3339),
	})
}

func memberStats(u models.Upstream) (upN, downN int) {
	for _, m := range u.Members {
		if m.IsDown || m.IsDrain {
			downN++
		} else {
			upN++
		}
	}
	return
}
