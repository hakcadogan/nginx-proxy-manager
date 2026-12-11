package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Host firewall agent (REQ-FW-008 / REQ-FW-009): allowlisted IPC; no Docker socket.

type rule struct {
	Action      string `json:"action"`
	Direction   string `json:"direction"`
	Protocol    string `json:"protocol"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	DPort       string `json:"dport"`
	SPort       string `json:"sport"`
	Interface   string `json:"interface"`
	Comment     string `json:"comment"`
	Raw         string `json:"raw,omitempty"`
}

type applyReq struct {
	Rules             []rule   `json:"rules"`
	ManagementCIDRs   []string `json:"management_cidrs"`
	ManagementSSHPort string   `json:"management_ssh_port"`
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	token := os.Getenv("FIREWALL_AGENT_TOKEN")
	if token == "" {
		log.Error("FIREWALL_AGENT_TOKEN required")
		os.Exit(1)
	}
	addr := getenv("HTTP_ADDR", "127.0.0.1:8092")
	stateDir := getenv("FW_STATE_DIR", "/var/lib/nsp/firewall")
	_ = os.MkdirAll(stateDir, 0o700)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /v1/status", auth(token, func(w http.ResponseWriter, r *http.Request) {
		st := detectStatus()
		writeJSON(w, 200, st)
	}))
	mux.HandleFunc("GET /v1/rules", auth(token, func(w http.ResponseWriter, r *http.Request) {
		st := detectStatus()
		if !st.Active {
			writeJSON(w, 200, map[string]any{"backend": st.Backend, "active": false, "nsp_active": st.NspActive, "rules": []rule{}, "raw": ""})
			return
		}
		rules, raw, err := listRules(st.Backend)
		if err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"backend": st.Backend, "active": true, "nsp_active": st.NspActive, "rules": rules, "raw": raw})
	}))
	mux.HandleFunc("POST /v1/validate", auth(token, func(w http.ResponseWriter, r *http.Request) {
		req, ok := decodeApply(w, r)
		if !ok {
			return
		}
		if err := validateRules(req); err != nil {
			writeJSON(w, 422, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		st := detectStatus()
		script, err := renderApply(st.Backend, req.Rules)
		if err != nil {
			writeJSON(w, 422, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "backend": st.Backend, "preview": script})
	}))
	// apply / start / reload: load NSP desired rules (REQ-FW-006 / REQ-FW-009)
	doApply := func(w http.ResponseWriter, r *http.Request) {
		req, ok := decodeApply(w, r)
		if !ok {
			return
		}
		out, err := applyWithSnapshot(stateDir, req)
		if err != nil {
			writeJSON(w, statusForApplyErr(err), map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSON(w, 200, out)
	}
	mux.HandleFunc("POST /v1/apply", auth(token, doApply))
	mux.HandleFunc("POST /v1/start", auth(token, doApply))
	mux.HandleFunc("POST /v1/reload", auth(token, doApply))
	mux.HandleFunc("POST /v1/stop", auth(token, func(w http.ResponseWriter, r *http.Request) {
		st := detectStatus()
		if err := stopNSP(st.Backend); err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "backend": st.Backend, "nsp_active": false, "action": "stop"})
	}))
	mux.HandleFunc("POST /v1/restart", auth(token, func(w http.ResponseWriter, r *http.Request) {
		req, ok := decodeApply(w, r)
		if !ok {
			return
		}
		st := detectStatus()
		_ = stopNSP(st.Backend)
		out, err := applyWithSnapshot(stateDir, req)
		if err != nil {
			writeJSON(w, statusForApplyErr(err), map[string]any{"ok": false, "message": err.Error()})
			return
		}
		out["action"] = "restart"
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("POST /v1/rollback", auth(token, func(w http.ResponseWriter, r *http.Request) {
		st := detectStatus()
		snapPath := filepath.Join(stateDir, "last-good."+st.Backend)
		b, err := os.ReadFile(snapPath)
		if err != nil {
			writeJSON(w, 404, map[string]any{"ok": false, "message": "no last-good snapshot"})
			return
		}
		if err := restoreSnapshot(st.Backend, string(b)); err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "backend": st.Backend})
	}))

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Info("firewall-agent listening", "addr", addr, "state_dir", stateDir)
	if err := srv.ListenAndServe(); err != nil {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}

type statusResp struct {
	OK                 bool   `json:"ok"`
	Active             bool   `json:"active"`
	NspActive          bool   `json:"nsp_active"`
	DockerUserActive   bool   `json:"docker_user_active"`
	Backend            string `json:"backend"`
	Detail             string `json:"detail"`
	AgentBuild         string `json:"agent_build"`
}

// agentBuild bumps when Docker-publish filtering changes — panel/install can detect stale binaries.
const agentBuild = "2026.12.11-docker-user3"

func decodeApply(w http.ResponseWriter, r *http.Request) (applyReq, bool) {
	var req applyReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "message": "invalid json"})
		return req, false
	}
	return req, true
}

func applyWithSnapshot(stateDir string, req applyReq) (map[string]any, error) {
	if err := validateRules(req); err != nil {
		return nil, err
	}
	st := detectStatus()
	if !st.Active && st.Backend == "none" {
		return nil, fmt.Errorf("no supported firewall backend")
	}
	snap, err := snapshot(st.Backend)
	if err != nil {
		return nil, fmt.Errorf("snapshot failed: %w", err)
	}
	snapPath := filepath.Join(stateDir, "last-good."+st.Backend)
	if err := os.WriteFile(snapPath, []byte(snap), 0o600); err != nil {
		return nil, fmt.Errorf("save snapshot failed")
	}
	if err := applyRules(st.Backend, req.Rules); err != nil {
		_ = restoreSnapshot(st.Backend, snap)
		return nil, fmt.Errorf("apply failed, rolled back: %w", err)
	}
	return map[string]any{
		"ok": true, "backend": st.Backend, "snapshot_path": snapPath,
		"rules": len(req.Rules), "nsp_active": true,
		"docker_user_active": dockerUserProtected(),
		"agent_build":        agentBuild,
	}, nil
}

func statusForApplyErr(err error) int {
	msg := err.Error()
	if strings.Contains(msg, "lockout") || strings.Contains(msg, "management") {
		return 422
	}
	if strings.Contains(msg, "no supported") {
		return 409
	}
	return 500
}

func detectStatus() statusResp {
	nsp := nspTableActive()
	du := dockerUserProtected()
	withMeta := func(st statusResp) statusResp {
		st.NspActive = nsp
		st.DockerUserActive = du
		st.AgentBuild = agentBuild
		if st.NspActive && !du {
			extra := "DOCKER-USER not armed — install latest agent and Apply"
			if st.Detail == "" {
				st.Detail = extra
			} else if !strings.Contains(st.Detail, "DOCKER-USER") {
				st.Detail = st.Detail + "; " + extra
			}
		}
		return st
	}
	// Prefer the admin-facing manager. Ubuntu UFW sits on nft; detecting nft first
	// made import pull opaque UFW/Docker chains as "*/*" junk (REQ-FW-001/002).
	if active, detail := ufwActive(); active {
		return withMeta(statusResp{OK: true, Active: true, Backend: "ufw", Detail: detail})
	}
	if path, err := exec.LookPath("firewall-cmd"); err == nil {
		out, err := exec.Command(path, "--state").CombinedOutput()
		active := err == nil && strings.Contains(strings.ToLower(string(out)), "running")
		if active {
			return withMeta(statusResp{OK: true, Active: true, Backend: "firewalld", Detail: strings.TrimSpace(string(out))})
		}
	}
	if path, err := exec.LookPath("nft"); err == nil {
		out, err := exec.Command(path, "list", "ruleset").CombinedOutput()
		if err == nil {
			_ = out
			return withMeta(statusResp{OK: true, Active: true, Backend: "nftables", Detail: "nft available"})
		}
		return withMeta(statusResp{OK: true, Active: false, Backend: "nftables", Detail: "nft present but list failed"})
	}
	if path, err := exec.LookPath("firewall-cmd"); err == nil {
		out, _ := exec.Command(path, "--state").CombinedOutput()
		return withMeta(statusResp{OK: true, Active: false, Backend: "firewalld", Detail: strings.TrimSpace(string(out))})
	}
	if path, err := exec.LookPath("ufw"); err == nil {
		out, _ := exec.Command(path, "status").CombinedOutput()
		return withMeta(statusResp{OK: true, Active: false, Backend: "ufw", Detail: firstLine(string(out))})
	}
	if path, err := exec.LookPath("iptables"); err == nil {
		out, err := exec.Command(path, "-S").CombinedOutput()
		if err == nil {
			return withMeta(statusResp{OK: true, Active: len(out) > 0, Backend: "iptables", Detail: "iptables-save available"})
		}
		return withMeta(statusResp{OK: true, Active: false, Backend: "iptables", Detail: err.Error()})
	}
	return withMeta(statusResp{OK: true, Active: false, Backend: "none", Detail: "no nft/firewalld/ufw/iptables"})
}

func ufwActive() (bool, string) {
	// Trust `ufw status` when it runs. systemctl can show ufw.service active while
	// the firewall itself is inactive (common on Ubuntu). Conf is only a fallback
	// when the CLI is blocked by systemd hardening.
	path, err := exec.LookPath("ufw")
	if err == nil {
		out, err := exec.Command(path, "status").CombinedOutput()
		s := string(out)
		if err == nil {
			low := strings.ToLower(s)
			if strings.Contains(low, "status: active") {
				return true, firstLine(s)
			}
			if strings.Contains(low, "status: inactive") {
				return false, firstLine(s)
			}
		}
	}
	return ufwEnabledFromConf()
}

func ufwEnabledFromConf() (bool, string) {
	b, err := os.ReadFile("/etc/ufw/ufw.conf")
	if err != nil {
		return false, ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		low := strings.ToLower(t)
		if strings.HasPrefix(low, "enabled=") {
			v := strings.TrimSpace(strings.TrimPrefix(low, "enabled="))
			if v == "yes" {
				return true, "ufw enabled (ufw.conf)"
			}
			return false, "ufw disabled (ufw.conf)"
		}
	}
	return false, ""
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func auth(token string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Agent-Token") != token {
			writeJSON(w, 401, map[string]any{"ok": false, "message": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func getenv(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
