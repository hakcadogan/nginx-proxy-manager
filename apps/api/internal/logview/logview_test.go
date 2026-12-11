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
	_ = os.WriteFile(filepath.Join(root, "ignore.txt"), []byte("x"), 0o644)

	files, err := List(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Path != "nginx/proxy_host/example.com.log" {
		t.Fatalf("%+v", files)
	}
	if files[0].Category != "nginx" {
		t.Fatal(files[0].Category)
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
