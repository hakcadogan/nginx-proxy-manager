package nginxcfg

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/models"
)

const maxRateRules = 40

var (
	rateRuleMethodOK = map[string]bool{
		"GET": true, "HEAD": true, "POST": true, "PUT": true,
		"PATCH": true, "DELETE": true, "OPTIONS": true,
	}
	rateRulePeriodOK     = map[int]bool{10: true, 30: true, 60: true, 120: true, 300: true, 600: true}
	rateRuleHeaderOK     = regexp.MustCompile(`(?i)^[A-Za-z0-9-]{1,64}$`)
	rateRuleSecretHeader = map[string]bool{
		"authorization": true, "cookie": true, "proxy-authorization": true, "set-cookie": true,
	}
)

// NormalizeRateRule validates and canonicalizes a rule (REQ-RATE-013).
func NormalizeRateRule(r models.RateLimitRule) (models.RateLimitRule, error) {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len(r.Name) > 64 {
		return r, fmt.Errorf("rule name required (max 64)")
	}
	r.PathPrefix = strings.TrimSpace(r.PathPrefix)
	if r.PathPrefix == "" {
		r.PathPrefix = "/"
	}
	if !pathRe.MatchString(r.PathPrefix) {
		return r, fmt.Errorf("invalid path prefix")
	}
	seen := map[string]bool{}
	var methods []string
	for _, m := range r.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m == "" {
			continue
		}
		if !rateRuleMethodOK[m] {
			return r, fmt.Errorf("unsupported method %s", m)
		}
		if seen[m] {
			continue
		}
		seen[m] = true
		methods = append(methods, m)
	}
	r.Methods = methods
	r.Characteristic = strings.ToLower(strings.TrimSpace(r.Characteristic))
	if r.Characteristic == "" {
		r.Characteristic = "ip"
	}
	if r.Characteristic != "ip" && r.Characteristic != "header" {
		return r, fmt.Errorf("characteristic must be ip or header")
	}
	r.HeaderName = strings.TrimSpace(r.HeaderName)
	if r.Characteristic == "header" {
		if !rateRuleHeaderOK.MatchString(r.HeaderName) {
			return r, fmt.Errorf("invalid header name")
		}
		if rateRuleSecretHeader[strings.ToLower(r.HeaderName)] {
			return r, fmt.Errorf("header %s cannot be a counter key", r.HeaderName)
		}
	} else {
		r.HeaderName = ""
	}
	if r.RequestsPerPeriod < 1 || r.RequestsPerPeriod > 100000 {
		return r, fmt.Errorf("requests_per_period must be 1..100000")
	}
	if !rateRulePeriodOK[r.PeriodSeconds] {
		return r, fmt.Errorf("period_seconds must be 10, 30, 60, 120, 300 or 600")
	}
	if r.DurationSeconds < 1 || r.DurationSeconds > 86400 {
		return r, fmt.Errorf("duration_seconds must be 1..86400")
	}
	if r.HostID != nil && *r.HostID == uuid.Nil {
		r.HostID = nil
	}
	return r, nil
}

func ruleShortID(id uuid.UUID) string {
	s := strings.ReplaceAll(id.String(), "-", "")
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func ruleRatePerMinute(requests, period int) int {
	rpm := (requests * 60) / period
	if rpm < 1 {
		return 1
	}
	return rpm
}

func nginxHeaderVar(name string) string {
	return "$http_" + strings.ReplaceAll(strings.ToLower(name), "-", "_")
}

type renderedRateRules struct {
	Maps  string
	Zones []ruleZone
}

type ruleZone struct {
	Key  string
	Name string
	Rate int
}

func ruleAppliesToHost(rule models.RateLimitRule, hostID uuid.UUID) bool {
	if !rule.Enabled {
		return false
	}
	if rule.HostID == nil {
		return true
	}
	return *rule.HostID == hostID
}

// renderRateRuleMaps builds http-level maps and zones. Empty key skips accounting.
func renderRateRuleMaps(rules []models.RateLimitRule) (renderedRateRules, error) {
	var out renderedRateRules
	var b strings.Builder
	for _, raw := range rules {
		rule, err := NormalizeRateRule(raw)
		if err != nil {
			return out, fmt.Errorf("rate rule %s: %w", raw.Name, err)
		}
		if !rule.Enabled || rule.ID == uuid.Nil {
			continue
		}
		id := ruleShortID(rule.ID)
		keyVar := "$binary_remote_addr"
		if rule.Characteristic == "header" {
			hv := nginxHeaderVar(rule.HeaderName)
			b.WriteString(fmt.Sprintf("    map %s $rlh_%s {\n", hv, id))
			b.WriteString("        default $binary_remote_addr;\n")
			b.WriteString("        \"~^([A-Za-z0-9._~-]{1,64})\" $1;\n")
			b.WriteString("    }\n")
			keyVar = "$rlh_" + id
		}
		needMatch := rule.PathPrefix != "/" || len(rule.Methods) > 0
		if needMatch {
			if len(rule.Methods) > 0 {
				b.WriteString(fmt.Sprintf("    map $request_method $rlm_%s {\n", id))
				b.WriteString("        default 0;\n")
				for _, m := range rule.Methods {
					b.WriteString(fmt.Sprintf("        %s 1;\n", m))
				}
				b.WriteString("    }\n")
			} else {
				b.WriteString(fmt.Sprintf("    map $request_method $rlm_%s { default 1; }\n", id))
			}
			if rule.PathPrefix != "/" {
				quoted := regexp.QuoteMeta(rule.PathPrefix)
				b.WriteString(fmt.Sprintf("    map $uri $rlp_%s {\n", id))
				b.WriteString("        default 0;\n")
				b.WriteString(fmt.Sprintf("        \"~^%s(/|$)\" 1;\n", quoted))
				b.WriteString("    }\n")
			} else {
				b.WriteString(fmt.Sprintf("    map $uri $rlp_%s { default 1; }\n", id))
			}
			b.WriteString(fmt.Sprintf("    map \"$rlm_%s$rlp_%s\" $rlk_%s {\n", id, id, id))
			b.WriteString("        default \"\";\n")
			b.WriteString(fmt.Sprintf("        \"11\" %s;\n", keyVar))
			b.WriteString("    }\n")
			keyVar = "$rlk_" + id
		}
		out.Zones = append(out.Zones, ruleZone{
			Key: keyVar, Name: "rlr_" + id, Rate: ruleRatePerMinute(rule.RequestsPerPeriod, rule.PeriodSeconds),
		})
	}
	out.Maps = b.String()
	return out, nil
}

func rateRuleLimitLines(rules []models.RateLimitRule, hostID uuid.UUID, indent string) (string, int) {
	var b strings.Builder
	retry := 0
	for _, rule := range rules {
		if !ruleAppliesToHost(rule, hostID) || rule.ID == uuid.Nil {
			continue
		}
		id := ruleShortID(rule.ID)
		burst := rule.RequestsPerPeriod
		b.WriteString(fmt.Sprintf("%slimit_req zone=rlr_%s burst=%d nodelay;\n", indent, id, burst))
		if rule.DurationSeconds > retry {
			retry = rule.DurationSeconds
		}
	}
	return b.String(), retry
}
