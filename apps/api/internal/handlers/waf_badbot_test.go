package handlers

import (
	"reflect"
	"testing"

	"github.com/nginx-proxy-waf/api/internal/nginxcfg"
)

func TestParseBadBotSettingDefaultsAndEmpty(t *testing.T) {
	got := parseBadBotSetting("")
	if !reflect.DeepEqual(got, nginxcfg.DefaultBadBotPatterns) {
		t.Fatalf("missing setting should use defaults: %v", got)
	}
	got = parseBadBotSetting("not-json")
	if !reflect.DeepEqual(got, nginxcfg.DefaultBadBotPatterns) {
		t.Fatalf("invalid json should use defaults: %v", got)
	}
	got = parseBadBotSetting(`[]`)
	if len(got) != 0 {
		t.Fatalf("empty list must stay empty: %v", got)
	}
	got = parseBadBotSetting(`["curl/","SQLMap","sqlmap"]`)
	want := []string{"curl/", "SQLMap"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
