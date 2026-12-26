package wafmask

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
)

var (
	passwordKV = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie)\s*[=:]\s*([^\s&;"']+)`)
	bearer     = regexp.MustCompile(`(?i)(bearer\s+)[a-z0-9._\-+=/]+`)
	basicAuth  = regexp.MustCompile(`(?i)(basic\s+)[a-z0-9+/=]+`)
	creditCard = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
	// Three base64url segments can look like a hostname or a script name.
	// A match is redacted only after the header and payload decode as JWT JSON.
	jwtLike = regexp.MustCompile(`\b[A-Za-z0-9_-]*[A-Za-z][A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`)
)

// Redact secrets without truncating (file log tails — REQ-OBS-002).
func Redact(s string) string {
	if s == "" {
		return s
	}
	// Bearer/Basic before key=value so "Authorization=Bearer <token>" still redacts the credential.
	out := bearer.ReplaceAllString(s, "${1}***")
	out = basicAuth.ReplaceAllString(out, "${1}***")
	out = passwordKV.ReplaceAllString(out, "${1}=***")
	out = creditCard.ReplaceAllString(out, "***")
	out = jwtLike.ReplaceAllStringFunc(out, redactJWT)
	return out
}

func redactJWT(candidate string) string {
	if isCompactJWT(candidate) {
		return "***"
	}
	return candidate
}

// isCompactJWT reports a signed compact JWT: header JSON object with alg,
// payload JSON object, and a base64url signature (REQ-WAF-010).
func isCompactJWT(candidate string) bool {
	parts := strings.Split(candidate, ".")
	if len(parts) != 3 {
		return false
	}
	headerRaw, ok := decodeJWTSegment(parts[0])
	if !ok {
		return false
	}
	var header map[string]any
	if json.Unmarshal(headerRaw, &header) != nil {
		return false
	}
	alg, _ := header["alg"].(string)
	if strings.TrimSpace(alg) == "" {
		return false
	}
	payloadRaw, ok := decodeJWTSegment(parts[1])
	if !ok {
		return false
	}
	var payload map[string]any
	if json.Unmarshal(payloadRaw, &payload) != nil {
		return false
	}
	_, ok = decodeJWTSegment(parts[2])
	return ok
}

func decodeJWTSegment(seg string) ([]byte, bool) {
	if seg == "" {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return nil, false
	}
	return raw, true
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
