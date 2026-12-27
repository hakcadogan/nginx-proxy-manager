package nginxcfg

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/nginx-proxy-waf/api/internal/models"
)

const maxStaticRatePaths = 16

// Static asset extensions. A request is static only when the path is also under
// a host-declared prefix (REQ-RATE-011). Extension alone is not enough.
var staticRateExts = []string{
	"css", "js", "mjs", "map",
	"jpg", "jpeg", "png", "gif", "webp", "avif", "svg", "ico",
	"woff", "woff2", "ttf", "otf",
}

var staticRatePathRe = regexp.MustCompile(`^/[A-Za-z0-9._~/-]+$`)

// NormalizeStaticRatePaths trims prefixes, forces a trailing slash, and drops duplicates.
func NormalizeStaticRatePaths(paths []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if p != "/" && !strings.HasSuffix(p, "/") {
			p += "/"
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// ValidateStaticRate checks the host static profile and path list (REQ-RATE-011).
func ValidateStaticRate(h models.ProxyHost) error {
	paths := NormalizeStaticRatePaths(h.StaticRatePaths)
	if h.StaticRateLimitProfileID == nil && len(paths) == 0 {
		return nil
	}
	if h.ProxyProtocol == "grpc" {
		return fmt.Errorf("static rate limit is not supported on grpc hosts")
	}
	if h.StaticRateLimitProfileID == nil || len(paths) == 0 {
		return fmt.Errorf("static rate limit needs both a profile and at least one path")
	}
	if len(paths) > maxStaticRatePaths {
		return fmt.Errorf("static rate paths max %d", maxStaticRatePaths)
	}
	for _, p := range paths {
		if p == "/" || strings.Contains(p, "..") || !staticRatePathRe.MatchString(p) {
			return fmt.Errorf("invalid static rate path %q", p)
		}
	}
	return nil
}

func staticRateRegex(prefix string) string {
	return "^" + regexp.QuoteMeta(prefix) + `.+\.(?:` + strings.Join(staticRateExts, "|") + `)$`
}

func hostUsesStaticRate(h models.ProxyHost) bool {
	return h.StaticRateLimitProfileID != nil && len(NormalizeStaticRatePaths(h.StaticRatePaths)) > 0
}

func staticProfileID(h models.ProxyHost) string {
	if h.StaticRateLimitProfileID == nil {
		return ""
	}
	return h.StaticRateLimitProfileID.String()
}
