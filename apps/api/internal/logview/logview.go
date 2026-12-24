// Package logview lists and tails files under /data/logs safely (REQ-OBS-002).
package logview

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	// Active or rotated: name.log / name.log.1
	logNameRe = regexp.MustCompile(`(?i)^[a-z0-9._-]+\.log(\.\d+)?$`)
)

// FileInfo is a log file relative to the logs root.
type FileInfo struct {
	Path     string    `json:"path"`
	Category string    `json:"category"`
	Kind     string    `json:"kind"`
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	ModTime  time.Time `json:"mod_time"`
}

// CategoryFromRel maps relative path to a UI category.
func CategoryFromRel(rel string) string {
	rel = filepath.ToSlash(rel)
	switch {
	case strings.HasPrefix(rel, "nginx/"):
		return "nginx"
	case strings.HasPrefix(rel, "api/"):
		return "api"
	case strings.HasPrefix(rel, "crowdsec/"):
		return "crowdsec"
	default:
		return "other"
	}
}

// KindFromRel maps a log path to access / error / other (REQ-OBS-002).
func KindFromRel(rel string) string {
	rel = strings.ToLower(filepath.ToSlash(rel))
	base := rel
	if i := strings.LastIndex(rel, "/"); i >= 0 {
		base = rel[i+1:]
	}
	switch {
	case strings.Contains(rel, "/proxy_host_error/") || strings.HasPrefix(rel, "proxy_host_error/"):
		return "error"
	case base == "error.log" || strings.HasPrefix(base, "error.log."):
		return "error"
	case base == "fallback_error.log" || strings.HasPrefix(base, "fallback_error.log."):
		return "error"
	case strings.Contains(rel, "/proxy_host/") || strings.HasPrefix(rel, "proxy_host/"):
		return "access"
	case base == "fallback_access.log" || strings.HasPrefix(base, "fallback_access.log."):
		return "access"
	case strings.HasPrefix(base, "access.log"):
		return "access"
	default:
		return "other"
	}
}

func kindRank(kind string) int {
	switch kind {
	case "access":
		return 0
	case "error":
		return 1
	default:
		return 2
	}
}

func isLogFileName(name string) bool {
	return logNameRe.MatchString(name)
}

// Resolve validates rel stays under root and names an allowed log file.
func Resolve(root, rel string) (abs string, cleanRel string, err error) {
	root = filepath.Clean(root)
	rel = filepath.ToSlash(strings.TrimSpace(rel))
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" || strings.Contains(rel, "..") {
		return "", "", fmt.Errorf("invalid path")
	}
	base := filepath.Base(rel)
	if !isLogFileName(base) {
		return "", "", fmt.Errorf("invalid log file name")
	}
	abs = filepath.Clean(filepath.Join(root, filepath.FromSlash(rel)))
	relToRoot, err := filepath.Rel(root, abs)
	if err != nil || strings.HasPrefix(relToRoot, "..") {
		return "", "", fmt.Errorf("path escapes logs root")
	}
	return abs, filepath.ToSlash(relToRoot), nil
}

// List walks root for *.log and *.log.N files.
func List(root string) ([]FileInfo, error) {
	root = filepath.Clean(root)
	var out []FileInfo
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !isLogFileName(d.Name()) {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		out = append(out, FileInfo{
			Path:     relSlash,
			Category: CategoryFromRel(relSlash),
			Kind:     KindFromRel(relSlash),
			Name:     d.Name(),
			Size:     info.Size(),
			ModTime:  info.ModTime().UTC(),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return kindRank(out[i].Kind) < kindRank(out[j].Kind)
		}
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Path < out[j].Path
	})
	return out, nil
}

// TailResult is the last N lines of a log file (secrets redacted by caller).
type TailResult struct {
	Path      string    `json:"path"`
	Category  string    `json:"category"`
	Kind      string    `json:"kind"`
	Size      int64     `json:"size"`
	ModTime   time.Time `json:"mod_time"`
	Lines     []string  `json:"lines"`
	Truncated bool      `json:"truncated"`
}

const maxReadBytes = 2 << 20 // 2 MiB from end

// Tail returns the last `lines` lines of rel (default 200, max 2000).
func Tail(root, rel string, lines int) (TailResult, error) {
	var zero TailResult
	if lines <= 0 {
		lines = 200
	}
	if lines > 2000 {
		lines = 2000
	}
	abs, cleanRel, err := Resolve(root, rel)
	if err != nil {
		return zero, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return zero, fmt.Errorf("log not found")
	}
	if st.IsDir() {
		return zero, fmt.Errorf("not a file")
	}
	raw, truncated, err := readTailBytes(abs, st.Size(), maxReadBytes)
	if err != nil {
		return zero, err
	}
	all := splitLines(string(raw))
	if len(all) > lines {
		all = all[len(all)-lines:]
		truncated = true
	}
	return TailResult{
		Path:      cleanRel,
		Category:  CategoryFromRel(cleanRel),
		Kind:      KindFromRel(cleanRel),
		Size:      st.Size(),
		ModTime:   st.ModTime().UTC(),
		Lines:     all,
		Truncated: truncated,
	}, nil
}

func readTailBytes(path string, size, maxBytes int64) ([]byte, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	truncated := false
	start := int64(0)
	if size > maxBytes {
		start = size - maxBytes
		truncated = true
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, false, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if truncated {
		// Drop partial first line
		if i := strings.IndexByte(string(data), '\n'); i >= 0 && i+1 < len(data) {
			data = data[i+1:]
		}
	}
	return data, truncated, nil
}

func splitLines(s string) []string {
	if s == "" {
		return []string{}
	}
	sc := bufio.NewScanner(strings.NewReader(s))
	// Allow long access-log lines
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 1024*1024)
	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}

// FilterLines keeps lines containing q (case-insensitive). Empty q = all.
func FilterLines(lines []string, q string) []string {
	q = strings.TrimSpace(q)
	if q == "" {
		return lines
	}
	lq := strings.ToLower(q)
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		if strings.Contains(strings.ToLower(ln), lq) {
			out = append(out, ln)
		}
	}
	return out
}
