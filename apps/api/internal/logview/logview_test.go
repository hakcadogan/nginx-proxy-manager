package logview

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	for _, bad := range []string{"../etc/passwd", "nginx/../../secret.log", "", "foo.txt", "nginx/x.log.bak"} {
		if _, _, err := Resolve(root, bad); err == nil {
			t.Fatalf("expected reject for %q", bad)
		}
	}
}

func TestListAndTail(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "nginx", "proxy_host")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "example.com.log")
	body := strings.Repeat("line-keep\n", 5) + "password=supersecret token=abc\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	errDir := filepath.Join(root, "nginx", "proxy_host_error")
	if err := os.MkdirAll(errDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(errDir, "example.com.log"), []byte("2026/12/24 12:00:00 [error] 1#1: *1 [client 1.1.1.1] boom\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "ignore.txt"), []byte("x"), 0o644)

	files, err := List(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Path != "nginx/proxy_host/example.com.log" {
		t.Fatalf("%+v", files)
	}
	if files[1].Kind != "error" {
		t.Fatalf("%+v", files[1])
	}
	if files[0].Category != "nginx" {
		t.Fatal(files[0].Category)
	}
	if files[0].Kind != "access" {
		t.Fatal(files[0].Kind)
	}

	tr, err := Tail(root, "nginx/proxy_host/example.com.log", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Lines) < 2 {
		t.Fatalf("lines: %v", tr.Lines)
	}
	joined := strings.Join(tr.Lines, "\n")
	if !strings.Contains(joined, "line-keep") {
		t.Fatal(joined)
	}
}

func TestFilterLines(t *testing.T) {
	in := []string{"GET /a", "POST /b", "GET /c"}
	out := FilterLines(in, "get")
	if len(out) != 2 {
		t.Fatal(out)
	}
}

func TestKindFromRel(t *testing.T) {
	cases := map[string]string{
		"nginx/proxy_host/behice_local.log":           "access",
		"nginx/proxy_host/behice_local.ssl.log":       "access",
		"nginx/proxy_host/behice_local.log.1":         "access",
		"nginx/fallback_access.log":                   "access",
		"nginx/fallback_access.log.2":                 "access",
		"nginx/proxy_host_error/behice_local.log":     "error",
		"nginx/proxy_host_error/behice_local.ssl.log": "error",
		"nginx/error.log":                             "error",
		"nginx/error.log.1":                           "error",
		"nginx/fallback_error.log":                    "error",
		"nginx/modsec_audit.log":                      "other",
		"nginx/modsec_debug.log":                      "other",
		"api/app.log":                                 "other",
		"crowdsec/crowdsec.log":                       "other",
	}
	for rel, want := range cases {
		if got := KindFromRel(rel); got != want {
			t.Fatalf("%s: got %s want %s", rel, got, want)
		}
	}
}
