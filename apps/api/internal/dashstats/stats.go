// Package dashstats builds dashboard chart series from access logs (REQ-UI-010).
package dashstats

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	WindowHours   = 24
	maxFileBytes  = 4 << 20
	maxTotalBytes = 32 << 20
	maxFiles      = 40
)

var combinedRe = regexp.MustCompile(`\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "[^"]*" (\d{3})\b`)

// HourPoint is one hourly request bucket.
type HourPoint struct {
	T     time.Time `json:"t"`
	Count int       `json:"count"`
	S2    int       `json:"s2"`
	S3    int       `json:"s3"`
	S4    int       `json:"s4"`
	S5    int       `json:"s5"`
}

// Totals are window sums for the request chart.
type Totals struct {
	Requests int `json:"requests"`
	S2       int `json:"s2"`
	S3       int `json:"s3"`
	S4       int `json:"s4"`
	S5       int `json:"s5"`
}

// AccessSeries is the last WindowHours of proxy access traffic.
type AccessSeries struct {
	Hours  []HourPoint `json:"hours"`
	Totals Totals      `json:"totals"`
}

type accessHit struct {
	at     time.Time
	status int
}

// ParseAccessLine extracts time and status from combined or JSON access lines.
func ParseAccessLine(line string) (time.Time, int, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return time.Time{}, 0, false
	}
	if strings.HasPrefix(line, "{") {
		var row struct {
			Time   string `json:"time"`
			Status int    `json:"status"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil || row.Status < 100 {
			return time.Time{}, 0, false
		}
		at, err := time.Parse(time.RFC3339, row.Time)
		if err != nil {
			return time.Time{}, 0, false
		}
		return at, row.Status, true
	}
	m := combinedRe.FindStringSubmatch(line)
	if len(m) != 3 {
		return time.Time{}, 0, false
	}
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[1])
	if err != nil {
		return time.Time{}, 0, false
	}
	status, err := strconv.Atoi(m[2])
	if err != nil {
		return time.Time{}, 0, false
	}
	return at, status, true
}

// ScanAccess reads recent proxy access logs under root/nginx/proxy_host.
func ScanAccess(root string, now time.Time) (AccessSeries, error) {
	now = now.UTC()
	start := now.Add(-WindowHours * time.Hour).Truncate(time.Hour)
	buckets := emptyHours(start)
	dir := filepath.Join(root, "nginx", "proxy_host")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return seriesFrom(buckets), nil
		}
		return AccessSeries{}, err
	}
	type cand struct {
		path string
		mod  time.Time
	}
	var files []cand
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".log") && !strings.Contains(name, ".log.") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(start) {
			continue
		}
		files = append(files, cand{path: filepath.Join(dir, name), mod: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
	if len(files) > maxFiles {
		files = files[:maxFiles]
	}
	var read int64
	for _, f := range files {
		if read >= maxTotalBytes {
			break
		}
		n, hits, err := readHits(f.path, start, now)
		read += n
		if err != nil {
			continue
		}
		for _, h := range hits {
			addHit(buckets, h)
		}
	}
	return seriesFrom(buckets), nil
}

func readHits(path string, start, now time.Time) (int64, []accessHit, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, nil, err
	}
	var skipPartial bool
	if info.Size() > maxFileBytes {
		if _, err := f.Seek(info.Size()-maxFileBytes, io.SeekStart); err != nil {
			return 0, nil, err
		}
		skipPartial = true
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	if skipPartial {
		sc.Scan()
	}
	var hits []accessHit
	for sc.Scan() {
		at, status, ok := ParseAccessLine(sc.Text())
		if !ok || at.Before(start) || at.After(now.Add(time.Hour)) {
			continue
		}
		hits = append(hits, accessHit{at: at.UTC(), status: status})
	}
	n := info.Size()
	if n > maxFileBytes {
		n = maxFileBytes
	}
	return n, hits, sc.Err()
}

func emptyHours(start time.Time) map[int64]*HourPoint {
	out := make(map[int64]*HourPoint, WindowHours+1)
	for i := 0; i <= WindowHours; i++ {
		t := start.Add(time.Duration(i) * time.Hour)
		out[t.Unix()] = &HourPoint{T: t}
	}
	return out
}

func addHit(buckets map[int64]*HourPoint, h accessHit) {
	key := h.at.Truncate(time.Hour).Unix()
	b, ok := buckets[key]
	if !ok {
		return
	}
	b.Count++
	switch {
	case h.status >= 500:
		b.S5++
	case h.status >= 400:
		b.S4++
	case h.status >= 300:
		b.S3++
	case h.status >= 200:
		b.S2++
	}
}

func seriesFrom(buckets map[int64]*HourPoint) AccessSeries {
	keys := make([]int64, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	out := AccessSeries{Hours: make([]HourPoint, 0, len(keys))}
	for _, k := range keys {
		p := *buckets[k]
		out.Hours = append(out.Hours, p)
		out.Totals.Requests += p.Count
		out.Totals.S2 += p.S2
		out.Totals.S3 += p.S3
		out.Totals.S4 += p.S4
		out.Totals.S5 += p.S5
	}
	return out
}
