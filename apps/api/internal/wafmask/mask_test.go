package wafmask

import "testing"

// Public jwt.io example; not a live credential.
const sampleJWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

func TestMaskSecrets(t *testing.T) {
	in := `user=alice&password=super-secret-12&Authorization=Bearer abc.def.ghi`
	out := Mask(in)
	if contains(out, "super-secret") || contains(out, "abc.def") {
		t.Fatalf("secret leaked: %s", out)
	}
	if !contains(out, "***") {
		t.Fatalf("expected mask markers: %s", out)
	}
}

func TestMaskPreservesIPv4(t *testing.T) {
	in := "client 203.0.113.118 hit rule"
	out := Mask(in)
	if out != in {
		t.Fatalf("IPv4 must not be JWT-masked: got %q", out)
	}
}

func TestMaskPreservesDottedNames(t *testing.T) {
	for _, in := range []string{
		"host privacy-proxy.usercentrics.eu",
		"GET /uc-block.bundle.js",
		"asset uc-block.bundle.js loaded from privacy-proxy.usercentrics.eu",
	} {
		out := Mask(in)
		if out != in {
			t.Fatalf("dotted name must stay visible: in %q got %q", in, out)
		}
	}
}

func TestMaskRedactsCompactJWT(t *testing.T) {
	in := "upstream saw " + sampleJWT + " in body"
	out := Mask(in)
	if contains(out, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") || contains(out, sampleJWT) {
		t.Fatalf("jwt leaked: %s", out)
	}
	if !contains(out, "***") {
		t.Fatalf("expected jwt mask: %s", out)
	}
}

func TestMaskRedactsBearerAndBasic(t *testing.T) {
	in := "Authorization=Bearer opaque-session-token Authorization: Basic dXNlcjpwYXNz"
	out := Mask(in)
	if contains(out, "opaque-session-token") || contains(out, "dXNlcjpwYXNz") {
		t.Fatalf("auth credential leaked: %s", out)
	}
}

func TestMaskKeepsPasswordAndCard(t *testing.T) {
	in := "password=hunter2 card 4111111111111111"
	out := Mask(in)
	if contains(out, "hunter2") || contains(out, "4111111111111111") {
		t.Fatalf("password or card leaked: %s", out)
	}
}

func TestMaskRejectsJWTShapedNonToken(t *testing.T) {
	in := "eyJhbGciOi.payload.sig"
	out := Mask(in)
	if out != in {
		t.Fatalf("non-JWT three-part value masked: got %q", out)
	}
}

func TestMaskMapPreservesClientIP(t *testing.T) {
	m := map[string]any{
		"client_ip": "198.51.100.42",
		"uri":       "/callback?session=" + sampleJWT,
		"host":      "privacy-proxy.usercentrics.eu",
	}
	MaskMap(m)
	if m["client_ip"] != "198.51.100.42" {
		t.Fatalf("client_ip=%v", m["client_ip"])
	}
	if contains(m["uri"].(string), "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") {
		t.Fatalf("jwt leaked in uri: %v", m["uri"])
	}
	if m["host"] != "privacy-proxy.usercentrics.eu" {
		t.Fatalf("host=%v", m["host"])
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
