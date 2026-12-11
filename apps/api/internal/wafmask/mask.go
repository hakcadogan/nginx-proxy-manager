package wafmask

import (
	"regexp"
	"strings"
)

var (
	passwordKV = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie)\s*[=:]\s*([^\s&;"']+)`)
	bearer     = regexp.MustCompile(`(?i)(bearer\s+)[a-z0-9._\-+=/]+`)
	basicAuth  = regexp.MustCompile(`(?i)(basic\s+)[a-z0-9+/=]+`)
	creditCard = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
	// JWT-like: require a letter in the first segment so dotted IPv4 (1.2.3.4) is not redacted.
	jwtLike = regexp.MustCompile(`\b[A-Za-z0-9_-]*[A-Za-z][A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`)
)

// Redact secrets without truncating (file log tails — REQ-OBS-002).
func Redact(s string) string {
	if s == "" {
		return s
	}
	out := passwordKV.ReplaceAllString(s, "${1}=***")
	out = bearer.ReplaceAllString(out, "${1}***")
	out = basicAuth.ReplaceAllString(out, "${1}***")
	out = creditCard.ReplaceAllString(out, "***")
	out = jwtLike.ReplaceAllString(out, "***")
	return out
}

// Mask redacts secrets from WAF event payloads (REQ-WAF-010).
func Mask(s string) string {
	out := Redact(s)
	if len(out) > 512 {
		out = out[:512] + "…"
	}
	return out
}

// MaskMap applies Mask to common JSON string fields.
func MaskMap(m map[string]any) {
	for k, v := range m {
		switch t := v.(type) {
		case string:
			lk := strings.ToLower(k)
			// Preserve network identity fields used in IDS/WAF timeline (REQ-IDS-013).
			if lk == "client_ip" || lk == "remote_addr" || lk == "ip" {
				continue
			}
			if strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "authorization") {
				m[k] = "***"
			} else {
				m[k] = Mask(t)
			}
		case map[string]any:
			MaskMap(t)
		}
	}
}
