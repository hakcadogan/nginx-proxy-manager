package idssync

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nginx-proxy-waf/api/internal/crowdsec"
	"github.com/nginx-proxy-waf/api/internal/db"
	"github.com/nginx-proxy-waf/api/internal/models"
)

type ApplyFunc func(ctx context.Context) error

// Worker pulls CrowdSec decisions into ip_policies and optionally reapplies nginx (REQ-IDS-004).
type Worker struct {
	Store    *db.Store
	CS       *crowdsec.Client
	Log      *slog.Logger
	Apply    ApplyFunc
	FailOpen bool
	Interval time.Duration
}

func (w *Worker) Run(ctx context.Context) {
	if w.Interval <= 0 {
		w.Interval = 20 * time.Second
	}
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	w.tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.tick(ctx)
		}
	}
}

func (w *Worker) tick(ctx context.Context) {
	_, _ = w.Store.PurgeExpiredIPPolicies(ctx)
	if w.CS == nil || !w.CS.Enabled() {
		return
	}
	decisions, err := w.CS.Decisions(ctx)
	if err != nil {
		w.Log.Warn("crowdsec sync", "err", err.Error()) // never log key
		if w.FailOpen {
			// Lab: drop crowdsec-sourced bans when LAPI down (RISK-07 fail-open)
			_ = w.Store.DeleteCrowdSecPoliciesNotIn(ctx, nil)
		}
		// fail-closed: keep existing crowdsec rows
		return
	}
	before, _ := w.Store.ListIPPolicies(ctx, "")
	beforeFP := policyFingerprint(before)

	keepIPs := make([]string, 0, len(decisions))
	for _, ban := range collapseDecisions(decisions, time.Now().UTC()) {
		keepIPs = append(keepIPs, strings.ToLower(ban.IP))
		_ = w.Store.UpsertCrowdSecDecision(ctx, ban.ExternalID, ban.IP, ban.Reason, ban.Expires)
		for _, ev := range ban.Events {
			_, _ = w.Store.InsertSecurityEvent(ctx, models.SecurityEvent{
				Source: "crowdsec", RuleID: ev.Scenario, Message: ev.Scenario,
				ClientIP: ban.IP, PayloadSummary: fmt.Sprintf("ban %s via %s", ban.IP, ev.Origin),
				UniqueID: "cs-" + ev.ID,
			})
		}
	}
	if err := w.Store.DeleteCrowdSecPoliciesNotInIPs(ctx, keepIPs); err != nil {
		w.Log.Error("crowdsec purge", "err", err)
		return
	}
	after, _ := w.Store.ListIPPolicies(ctx, "")
	if policyFingerprint(after) == beforeFP || w.Apply == nil {
		return
	}
	applyCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if err := w.Apply(applyCtx); err != nil {
		w.Log.Error("crowdsec apply", "err", err)
	}
}

func policyFingerprint(items []models.IPPolicy) string {
	parts := make([]string, 0, len(items))
	for _, p := range items {
		parts = append(parts, p.Kind+"|"+p.IPCIDR+"|"+p.Source+"|"+p.ExternalID)
	}
	return strings.Join(parts, ";")
}

type collapsedBan struct {
	IP         string
	Reason     string
	ExternalID string
	Expires    *time.Time
	Events     []collapsedEvent
}

type collapsedEvent struct {
	ID       string
	Scenario string
	Origin   string
}

// collapseDecisions keeps one ban per IP. CrowdSec can raise several scenarios
// for the same address; the panel and nginx deny list show that IP once.
func collapseDecisions(decisions []crowdsec.Decision, now time.Time) []collapsedBan {
	order := make([]string, 0)
	byIP := map[string]*collapsedBan{}
	reasons := map[string]map[string]struct{}{}
	for _, d := range decisions {
		if !strings.EqualFold(d.Type, "ban") || strings.TrimSpace(d.Value) == "" {
			continue
		}
		ip := strings.TrimSpace(d.Value)
		key := strings.ToLower(ip)
		ext := strconv.FormatInt(d.ID, 10)
		if ext == "0" {
			ext = d.Origin + ":" + d.Value + ":" + d.Scenario
		}
		scenario := strings.TrimSpace(d.Scenario)
		if scenario == "" {
			scenario = "crowdsec"
		}
		var exp *time.Time
		if d.Duration != "" && d.Duration != "0s" {
			if dur, err := time.ParseDuration(d.Duration); err == nil {
				t := now.Add(dur)
				exp = &t
			}
		}
		cur, ok := byIP[key]
		if !ok {
			cur = &collapsedBan{IP: ip, ExternalID: ext, Expires: exp}
			byIP[key] = cur
			reasons[key] = map[string]struct{}{}
			order = append(order, key)
		}
		reasons[key][scenario] = struct{}{}
		cur.Events = append(cur.Events, collapsedEvent{ID: ext, Scenario: scenario, Origin: d.Origin})
		if smallerDecisionID(ext, cur.ExternalID) {
			cur.ExternalID = ext
		}
		if exp != nil && (cur.Expires == nil || exp.After(*cur.Expires)) {
			cur.Expires = exp
		}
	}
	out := make([]collapsedBan, 0, len(order))
	for _, key := range order {
		cur := byIP[key]
		names := make([]string, 0, len(reasons[key]))
		for name := range reasons[key] {
			names = append(names, name)
		}
		sort.Strings(names)
		cur.Reason = strings.Join(names, ", ")
		out = append(out, *cur)
	}
	return out
}

func smallerDecisionID(a, b string) bool {
	ai, aErr := strconv.ParseInt(a, 10, 64)
	bi, bErr := strconv.ParseInt(b, 10, 64)
	if aErr == nil && bErr == nil {
		return ai < bi
	}
	return a < b
}
