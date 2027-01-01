package assistant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateBaseURLRejectsCredentialsAndMetadata(t *testing.T) {
	if err := ValidateBaseURL("https://user:pass@example.com/v1"); err == nil {
		t.Fatal("expected credential rejection")
	}
	if err := ValidateBaseURL("http://169.254.169.254/latest"); err == nil {
		t.Fatal("expected metadata rejection")
	}
	if err := ValidateBaseURL("http://host.docker.internal:11434/v1"); err != nil {
		t.Fatal(err)
	}
}

func TestSanitizeContextDropsSecretsAndClientIP(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
	in := map[string]any{
		"client_ip": "203.0.113.9",
		"message":   "Authorization: Bearer super-secret-token " + jwt,
		"token":     "abc",
		"domain":    "app.example",
	}
	out, err := SanitizeContext(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"203.0.113.9", "super-secret-token", jwt, `"token"`} {
		if strings.Contains(out, leak) {
			t.Fatalf("leaked %q in %s", leak, out)
		}
	}
	if !strings.Contains(out, "app.example") {
		t.Fatalf("domain missing: %s", out)
	}
}

func TestParseReplyDropsApplyDraft(t *testing.T) {
	reply := ParseReply(`{"answer":"bak","draft":{"kind":"config_apply","reason":"hemen uygula"}}`)
	if reply.Draft != nil {
		t.Fatalf("apply draft kept: %+v", reply.Draft)
	}
	reply = ParseReply(`{"answer":"istisna","draft":{"kind":"waf_exception","rule_id":"942100","reason":"false positive"}}`)
	if reply.Draft == nil || reply.Draft.RuleID != "942100" {
		t.Fatalf("exception draft lost: %+v", reply.Draft)
	}
}

func TestCompleteUsesBearerAndParsesContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("missing bearer")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": `{"answer":"ok","draft":null}`}}},
		})
	}))
	defer srv.Close()
	got, err := Complete(context.Background(), srv.URL+"/v1", "demo", "test-key", "sys", "user")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, `"answer":"ok"`) {
		t.Fatalf("content %s", got)
	}
}

func TestSaveKeyNotEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "assistant.key")
	if err := SaveKey(path, " secret-value "); err != nil {
		t.Fatal(err)
	}
	if LoadKey(path, "") != "secret-value" {
		t.Fatal("key round trip")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
}
