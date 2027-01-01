// Package assistant builds masked panel context and calls an OpenAI-compatible model (REQ-AI-*).
package assistant

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/nginx-proxy-waf/api/internal/wafmask"
)

const (
	ContextCounts = "counts"
	ContextMasked = "masked"
	MaxMessage    = 2000
	callTimeout   = 25 * time.Second
)

// Settings are non-secret assistant options (REQ-AI-001).
type Settings struct {
	Enabled bool   `json:"enabled"`
	BaseURL string `json:"base_url"`
	Model   string `json:"model"`
	Context string `json:"context"`
}

// Draft is a suggestion the panel may open; it is never applied by the assistant (REQ-AI-005).
type Draft struct {
	Kind       string `json:"kind"`
	RuleID     string `json:"rule_id,omitempty"`
	PathPrefix string `json:"path_prefix,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Name       string `json:"name,omitempty"`
	Action     string `json:"action,omitempty"`
	Direction  string `json:"direction,omitempty"`
	Source     string `json:"source,omitempty"`
}

// Reply is the validated model output.
type Reply struct {
	Answer string `json:"answer"`
	Draft  *Draft `json:"draft,omitempty"`
}

// NormalizeSettings fills defaults and rejects unknown context levels.
func NormalizeSettings(in Settings) (Settings, error) {
	in.BaseURL = strings.TrimSpace(in.BaseURL)
	in.Model = strings.TrimSpace(in.Model)
	in.Context = strings.TrimSpace(in.Context)
	if in.Context == "" {
		in.Context = ContextCounts
	}
	if in.Context != ContextCounts && in.Context != ContextMasked {
		return Settings{}, fmt.Errorf("context must be counts or masked")
	}
	if in.BaseURL != "" {
		if err := ValidateBaseURL(in.BaseURL); err != nil {
			return Settings{}, err
		}
	}
	if len(in.Model) > 120 {
		return Settings{}, fmt.Errorf("model is too long")
	}
	return in, nil
}

// ValidateBaseURL allows http(s) model endpoints without embedded credentials.
func ValidateBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("base_url must be an http(s) URL without credentials")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("base_url must be an http(s) URL without credentials")
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && ip.IsLinkLocalUnicast() {
		return fmt.Errorf("base_url host is not allowed")
	}
	if strings.EqualFold(host, "metadata.google.internal") {
		return fmt.Errorf("base_url host is not allowed")
	}
	return nil
}

// LoadKey reads the file secret, then the environment value. The key is never logged.
func LoadKey(path, env string) string {
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	return strings.TrimSpace(env)
}

// SaveKey writes the API key to a mode 0600 file.
func SaveKey(path, key string) error {
	key = strings.TrimSpace(key)
	if key == "" || path == "" {
		return fmt.Errorf("api key is empty")
	}
	if len(key) > 512 {
		return fmt.Errorf("api key is too long")
	}
	return os.WriteFile(path, []byte(key+"\n"), 0o600)
}

// RedactText masks secrets before a prompt or audit field is stored (REQ-AI-004).
func RedactText(s string) string {
	return wafmask.Redact(s)
}

// SanitizeContext drops client addresses and masks secret-looking fields.
func SanitizeContext(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return "", err
	}
	stripSensitive(decoded)
	clean, err := json.Marshal(decoded)
	if err != nil {
		return "", err
	}
	return wafmask.Redact(string(clean)), nil
}

func stripSensitive(v any) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			lk := strings.ToLower(k)
			if lk == "client_ip" || lk == "remote_addr" || lk == "imported_raw" || lk == "rendered" ||
				strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") ||
				strings.Contains(lk, "private_key") || lk == "authorization" {
				delete(t, k)
				continue
			}
			if s, ok := child.(string); ok {
				t[k] = wafmask.Mask(s)
				continue
			}
			stripSensitive(child)
		}
	case []any:
		for _, child := range t {
			stripSensitive(child)
		}
	}
}

// ParseReply accepts a JSON object or plain text. Invalid drafts are dropped (REQ-AI-005).
func ParseReply(raw string) Reply {
	raw = strings.TrimSpace(raw)
	var parsed Reply
	if strings.HasPrefix(raw, "{") && json.Unmarshal([]byte(raw), &parsed) == nil && strings.TrimSpace(parsed.Answer) != "" {
		parsed.Answer = wafmask.Redact(parsed.Answer)
		parsed.Draft = validDraft(parsed.Draft)
		return parsed
	}
	return Reply{Answer: wafmask.Redact(raw)}
}

func validDraft(d *Draft) *Draft {
	if d == nil {
		return nil
	}
	d.Kind = strings.TrimSpace(d.Kind)
	d.RuleID = strings.TrimSpace(d.RuleID)
	d.PathPrefix = strings.TrimSpace(d.PathPrefix)
	d.Reason = wafmask.Mask(strings.TrimSpace(d.Reason))
	d.Name = strings.TrimSpace(d.Name)
	d.Action = strings.TrimSpace(d.Action)
	d.Direction = strings.TrimSpace(d.Direction)
	d.Source = strings.TrimSpace(d.Source)
	switch d.Kind {
	case "waf_exception":
		if d.RuleID == "" || d.Reason == "" {
			return nil
		}
	case "firewall_rule":
		if d.Name == "" || (d.Action != "drop" && d.Action != "reject" && d.Action != "accept") {
			return nil
		}
		if d.Direction != "in" && d.Direction != "out" && d.Direction != "forward" {
			return nil
		}
	default:
		return nil
	}
	return d
}

// Complete calls an OpenAI-compatible chat completions endpoint.
func Complete(ctx context.Context, baseURL, model, apiKey, system, user string) (string, error) {
	if err := ValidateBaseURL(baseURL); err != nil {
		return "", err
	}
	endpoint := strings.TrimRight(baseURL, "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		endpoint += "/chat/completions"
	}
	body, err := json.Marshal(map[string]any{
		"model": model,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"temperature": 0.2,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	client := &http.Client{Timeout: callTimeout}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return "", fmt.Errorf("model status %d", res.StatusCode)
	}
	var decoded struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil || len(decoded.Choices) == 0 {
		return "", fmt.Errorf("model response missing content")
	}
	return decoded.Choices[0].Message.Content, nil
}

// SystemPrompt instructs the model to stay read-only.
func SystemPrompt(lang string) string {
	if lang == "en" {
		return "You are the NSP panel assistant. Answer only from the supplied context. Do not claim that you changed hosts, bans, WAF exceptions, certificates, config, or firewall rules. If a change looks useful, include a draft object; the operator must save it in the existing form. Never request or repeat secrets, private keys, tokens, or passwords. Reply with JSON: {\"answer\":\"...\",\"draft\":null} or a draft with kind waf_exception or firewall_rule."
	}
	return "NSP panel asistanısın. Yalnızca verilen bağlama göre yanıtla. Host, ban, WAF istisnası, sertifika, config veya firewall kuralını değiştirdiğini söyleme. Bir değişiklik uygunsa draft nesnesi ekle; kaydı operatör mevcut formda yapar. Secret, private key, token veya parola isteme ve tekrarlama. JSON yanıtla: {\"answer\":\"...\",\"draft\":null} veya kind değeri waf_exception ya da firewall_rule olan bir draft."
}
