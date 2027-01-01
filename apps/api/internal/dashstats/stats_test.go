package dashstats

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseAccessLineCombinedAndJSON(t *testing.T) {
	at, status, ok := ParseAccessLine(`203.0.113.10 - - [01/Jan/2027:10:15:00 +0300] "GET / HTTP/2.0" 200 12 "-" "Mozilla"`)
	if !ok || status != 200 || at.UTC().Format(time.RFC3339) != "2027-01-01T07:15:00Z" {
		t.Fatalf("combined: ok=%v status=%d at=%s", ok, status, at)
	}
	at, status, ok = ParseAccessLine(`{"time":"2027-01-01T07:15:00Z","status":503,"uri":"/"}`)
	if !ok || status != 503 || !at.Equal(time.Date(2027, 1, 1, 7, 15, 0, 0, time.UTC)) {
		t.Fatalf("json: ok=%v status=%d at=%s", ok, status, at)
	}
	if _, _, ok := ParseAccessLine("not a log line"); ok {
		t.Fatal("expected reject")
	}
}

func TestScanAccessBucketsRecentLines(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "nginx", "proxy_host")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 1, 12, 30, 0, 0, time.UTC)
	body := "" +
		"203.0.113.10 - - [01/Jan/2027:11:05:00 +0000] \"GET / HTTP/1.1\" 200 10 \"-\" \"ua\"\n" +
		"203.0.113.10 - - [01/Jan/2027:11:40:00 +0000] \"GET /missing HTTP/1.1\" 404 10 \"-\" \"ua\"\n" +
		"203.0.113.10 - - [31/Dec/2026:01:00:00 +0000] \"GET /old HTTP/1.1\" 500 10 \"-\" \"ua\"\n" +
		"{\"time\":\"2027-01-01T12:10:00Z\",\"status\":502}\n"
	path := filepath.Join(dir, "site.ssl.log")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, now, now); err != nil {
		t.Fatal(err)
	}
	series, err := ScanAccess(root, now)
	if err != nil {
		t.Fatal(err)
	}
	if series.Totals.Requests != 3 || series.Totals.S2 != 1 || series.Totals.S4 != 1 || series.Totals.S5 != 1 {
		t.Fatalf("totals %+v", series.Totals)
	}
}
