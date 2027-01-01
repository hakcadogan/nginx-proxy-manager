package nginxcfg

import (
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/models"
)

func TestRenderModSecOverlay(t *testing.T) {
	polID := uuid.New()
	hostID := uuid.New()
	before, after, err := RenderModSecOverlays(WAFRenderInput{
		Global: models.WAFPolicy{
			EngineMode: "DetectionOnly", ParanoiaLevel: 2, AuditRelevantOnly: true, Enabled: true,
		},
		Exceptions: []models.WAFException{
			{
				ID: uuid.New(), PolicyID: polID, RuleID: "942100", PathPrefix: "/api/legacy", Reason: "fp", Enabled: true,
			},
			{
				ID: uuid.New(), PolicyID: polID, HostID: &hostID, RuleID: "1100200",
				PathPrefix: "/admin", Reason: "scoped", Enabled: true,
			},
		},
		HostDomains: map[string][]string{hostID.String(): {"behice.local"}},
		CRSVersion:  "4.20.0",
		UAAllowlist: []string{"Googlebot", "MyMonitor/1.0"},
		IPAllowlist: []string{"203.0.113.10", "10.0.0.0/8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"id:10900000",
		"blocking_paranoia_level=2",
		"detection_paranoia_level=2",
		"inbound_anomaly_score_threshold=5",
		"/var/lib/nsp/modsec/bad-bots.txt",
		"id:1000100",
		"ua-allowlist.txt",
		"ip-allowlist.txt",
		"id:1000080",
		"ctl:ruleEngine=Off",
		"@ipMatchFromFile",
		"id:1000090",
		"skipAfter:END_NSP_BAD_BOT",
		"SecMarker END_NSP_BAD_BOT",
	} {
		if !strings.Contains(after, want) {
			t.Fatalf("missing %q in after overlay:\n%s", want, after)
		}
	}
	for _, want := range []string{
		"ctl:ruleRemoveById=942100",
		"/api/legacy",
		`SecRule REQUEST_HEADERS:Host "@rx ^behice\.local(?::\d+)?$"`,
		`"id:12001,phase:1,pass,nolog,chain"`,
		`SecRule REQUEST_URI "@beginsWith /admin"`,
		`ctl:ruleRemoveById=1100200`,
	} {
		if !strings.Contains(before, want) {
			t.Fatalf("missing %q in before overlay:\n%s", want, before)
		}
	}
	if strings.Contains(after, "ctl:ruleRemoveById=") {
		t.Fatalf("exceptions must not load after CRS:\n%s", after)
	}
}

func TestRenderModSecOverlayGlobalExceptionBeforeCRS(t *testing.T) {
	before, after, err := RenderModSecOverlays(WAFRenderInput{
		Global: models.WAFPolicy{EngineMode: "On", ParanoiaLevel: 1, Enabled: true},
		Exceptions: []models.WAFException{{
			ID: uuid.New(), RuleID: "930130", Reason: "fp", Enabled: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(before, `SecRule REQUEST_URI "@unconditionalMatch"`) || !strings.Contains(before, "ctl:ruleRemoveById=930130") {
		t.Fatalf("global exception missing from before overlay:\n%s", before)
	}
	if !strings.Contains(before, "id:12000,phase:1,pass,nolog") {
		t.Fatalf("exception id must stay below CRS ids:\n%s", before)
	}
	if strings.Contains(after, "930130") || strings.Contains(before, "SecRuleRemoveById 930130") {
		t.Fatalf("global exception must be a pre-CRS ctl rule\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestRenderModSecOverlayExceptionMatchesAliases(t *testing.T) {
	hostID := uuid.New()
	before, _, err := RenderModSecOverlays(WAFRenderInput{
		Global: models.WAFPolicy{EngineMode: "On", ParanoiaLevel: 1, Enabled: true},
		Exceptions: []models.WAFException{{
			ID: uuid.New(), HostID: &hostID, RuleID: "930130", Reason: "fp", Enabled: true,
		}},
		HostDomains: map[string][]string{
			hostID.String(): HostServerNames("bluediamondeu.com", []string{"www.bluediamondeu.com", "bluediamondeu.com"}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `SecRule REQUEST_HEADERS:Host "@rx ^(?:bluediamondeu\.com|www\.bluediamondeu\.com)(?::\d+)?$"`
	if !strings.Contains(before, want) {
		t.Fatalf("alias host match missing:\n%s", before)
	}
	if !strings.Contains(before, "ctl:ruleRemoveById=930130") {
		t.Fatalf("exception ctl missing:\n%s", before)
	}
}

func TestModSecMainLoadsExceptionsBeforeCRS(t *testing.T) {
	raw, err := os.ReadFile("../../../../deploy/nginx/modsec-main.conf")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	before := strings.Index(text, "overlay-before.conf")
	crs := strings.Index(text, "rules/*.conf")
	after := strings.Index(text, "/var/lib/nsp/modsec/overlay.conf")
	if before < 0 || crs < 0 || after < 0 || !(before < crs && crs < after) {
		t.Fatalf("exception overlay must load before CRS rules:\n%s", text)
	}
}

func TestRenderModSecOverlayEnvExceptionAlsoRemovesCustomBlock(t *testing.T) {
	polID := uuid.New()
	hostID := uuid.New()
	before, after, err := RenderModSecOverlays(WAFRenderInput{
		Global: models.WAFPolicy{
			EngineMode: "On", ParanoiaLevel: 1, AuditRelevantOnly: true, Enabled: true,
		},
		Exceptions: []models.WAFException{{
			ID: uuid.New(), PolicyID: polID, HostID: &hostID, RuleID: "930130",
			PathPrefix: "/.env", Reason: "allow env path", Enabled: true,
		}},
		HostDomains: map[string][]string{hostID.String(): {"behice.local"}},
		CustomRules: CustomRulesBundle{Global: DefaultGlobalCustomRules},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`ctl:ruleRemoveById=930130`,
		`ctl:ruleRemoveByTag=nsp/block-dotenv`,
		`ctl:ruleRemoveById=1100500`, // discovered from custom snippet, not a hardcoded constant path
		`@beginsWith /.env`,
	} {
		if !strings.Contains(before, want) {
			t.Fatalf("missing %q in before overlay:\n%s", want, before)
		}
	}
	if !strings.Contains(after, `tag:'nsp/block-dotenv'`) {
		t.Fatalf("custom rule missing from after overlay:\n%s", after)
	}
	if strings.Contains(before, `REQUEST_URI "@beginsWith`) && strings.Contains(before, `Host "@rx`) {
		// must not join two SecRule targets with a comma on one line
		for _, line := range strings.Split(before, "\n") {
			if strings.Contains(line, "SecRule") && strings.Contains(line, "REQUEST_HEADERS:Host") && strings.Contains(line, "REQUEST_URI") {
				t.Fatalf("invalid comma-joined SecRule: %s", line)
			}
		}
	}
}

func TestRenderModSecOverlayDisabledRules(t *testing.T) {
	out, err := RenderModSecOverlay(WAFRenderInput{
		Global: models.WAFPolicy{
			EngineMode: "DetectionOnly", ParanoiaLevel: 1, AuditRelevantOnly: true, Enabled: true,
		},
		DisabledRules: []string{"942100", "941100", "942100"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "SecRuleRemoveById 941100") || !strings.Contains(out, "SecRuleRemoveById 942100") {
		t.Fatalf("disabled rules missing:\n%s", out)
	}
	if strings.Count(out, "SecRuleRemoveById 942100") != 1 {
		t.Fatalf("expected dedupe of 942100:\n%s", out)
	}
}

func TestBadBotListDynamicPathAndEmptyDisablesRule(t *testing.T) {
	_, after, err := RenderModSecOverlays(WAFRenderInput{
		Global:   models.WAFPolicy{EngineMode: "DetectionOnly", ParanoiaLevel: 1, Enabled: true},
		BadBotUA: []string{"curl/", "sqlmap"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(after, "/var/lib/nsp/modsec/bad-bots.txt") || !strings.Contains(after, "id:1000100") {
		t.Fatalf("custom list should keep deny rule:\n%s", after)
	}
	if strings.Contains(after, "/etc/nginx/modsec/bad-bots.txt") {
		t.Fatalf("image path must not be used:\n%s", after)
	}
	_, empty, err := RenderModSecOverlays(WAFRenderInput{
		Global:   models.WAFPolicy{EngineMode: "DetectionOnly", ParanoiaLevel: 1, Enabled: true},
		BadBotUA: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(empty, "id:1000100") {
		t.Fatalf("empty list must disable rule:\n%s", empty)
	}
	if !strings.Contains(empty, "SecMarker END_NSP_BAD_BOT") {
		t.Fatalf("marker required:\n%s", empty)
	}
	f := FormatBadBotFile([]string{" SQLMap ", "sqlmap", "curl/"})
	if strings.Count(f, "SQLMap") != 1 || !strings.Contains(f, "curl/\n") {
		t.Fatalf("normalize failed: %s", f)
	}
	if got := EffectiveBadBotPatterns(nil); len(got) != len(DefaultBadBotPatterns) {
		t.Fatalf("nil should use defaults: %v", got)
	}
}

func TestValidateUAAllowlist(t *testing.T) {
	if err := ValidateUAAllowlistPatterns([]string{"Googlebot", "curl/"}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateUAAllowlistPatterns([]string{`evil";id:1`}); err == nil {
		t.Fatal("expected reject")
	}
	f := FormatUAAllowlistFile([]string{" Googlebot ", "Googlebot", "bingbot"})
	if !strings.Contains(f, "Googlebot\n") || strings.Count(f, "Googlebot") != 1 {
		t.Fatalf("normalize failed: %s", f)
	}
}

func TestValidateIPAllowlist(t *testing.T) {
	if err := ValidateIPAllowlistEntries([]string{"203.0.113.10", "10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateIPAllowlistEntries([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected reject")
	}
	got := NormalizeIPAllowlist([]string{" 10.0.0.1 ", "10.0.0.1", "10.0.0.0/8"})
	if len(got) != 2 {
		t.Fatalf("normalize: %v", got)
	}
	f := FormatIPAllowlistFile(got)
	if !strings.Contains(f, "10.0.0.1\n") || !strings.Contains(f, "10.0.0.0/8") {
		t.Fatalf("file: %s", f)
	}
	out, err := RenderModSecOverlay(WAFRenderInput{
		Global:      models.WAFPolicy{EngineMode: "On", ParanoiaLevel: 1, Enabled: true},
		IPAllowlist: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "id:1000080") {
		t.Fatal("empty IP allowlist must not emit rule")
	}
}

func TestHostEngineDirective(t *testing.T) {
	g := models.WAFPolicy{Enabled: true, EngineMode: "DetectionOnly"}
	d := HostEngineDirective(true, g, nil)
	if !strings.Contains(d, "modsecurity on;") || !strings.Contains(d, "engine-DetectionOnly.conf") {
		t.Fatalf("bad directive: %s", d)
	}
	block := HostEngineDirective(true, models.WAFPolicy{Enabled: true, EngineMode: "On"}, nil)
	if !strings.Contains(block, "engine-On.conf") {
		t.Fatalf("blocking missing: %s", block)
	}
	off := HostEngineDirective(false, g, nil)
	if !strings.Contains(off, "modsecurity off;") {
		t.Fatalf("expected off: %s", off)
	}
}

func TestWAFInRender(t *testing.T) {
	hostID := uuid.New()
	in := RenderInput{
		Hosts: []models.ProxyHost{{
			ID: hostID, PrimaryDomain: "waf.example.com",
			UpstreamScheme: "http", UpstreamHost: "example.com", UpstreamPort: 80,
			PathPrefix: "/", Enabled: true, WAFEnabled: true,
		}},
		WAF: &WAFRenderInput{
			Global: models.WAFPolicy{Enabled: true, EngineMode: "DetectionOnly", ParanoiaLevel: 1},
		},
	}
	out, _, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"load_module modules/ngx_http_modsecurity_module.so;",
		"modsecurity on;",
		"modsecurity_rules_file /etc/nginx/modsec/engine-DetectionOnly.conf;",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}
