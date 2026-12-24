#!/bin/bash
set -euo pipefail

apply_nsp_whitelist() {
  # Hub crowdsecurity/whitelists drops RFC1918, so Docker/WSL/LAN clients never
  # reach scenarios (REQ-IDS-004). Replace with loopback-only NSP parser.
  if [ ! -f /opt/nsp/whitelists.yaml ]; then
    return 0
  fi
  mkdir -p /etc/crowdsec/parsers/s02-enrich
  rm -f /etc/crowdsec/parsers/s02-enrich/whitelists.yaml
  cp /opt/nsp/whitelists.yaml /etc/crowdsec/parsers/s02-enrich/whitelists.yaml
  # Hub install may restore the symlink target; keep that file loopback-only too.
  hub=/etc/crowdsec/hub/parsers/s02-enrich/crowdsecurity/whitelists.yaml
  if [ -f "$hub" ] || [ -L "$hub" ]; then
    cp /opt/nsp/whitelists.yaml "$hub"
  fi
}

apply_overrides() {
  apply_nsp_whitelist
  if [ ! -d /nsp-overrides ]; then
    return 0
  fi
  mkdir -p /etc/crowdsec/scenarios
  for f in http-probing.yaml http-crawl-non_statics.yaml http-generic-bf.yaml; do
    if [ -f "/nsp-overrides/$f" ]; then
      cp "/nsp-overrides/$f" "/etc/crowdsec/scenarios/$f"
    fi
  done
  if [ -f /nsp-overrides/profiles.yaml ]; then
    cp /nsp-overrides/profiles.yaml /etc/crowdsec/profiles.yaml
  fi
}

# Keep hub index "fresh" so docker_start skips cscli hub update (CDN 403 in lab).
if [ -f /etc/crowdsec/hub/.index.json ]; then
  touch /etc/crowdsec/hub/.index.json || true
fi

# Control-plane agent (REQ-IDS-017): respawn loop + ignore HUP so exec/docker_start
# does not kill the supervisor (prod "agent not responding" / EOF on apply).
start_crowdsec_agent() {
  if [ -z "${CROWDSEC_AGENT_TOKEN:-}" ]; then
    echo "nsp: CROWDSEC_AGENT_TOKEN empty — crowdsec-agent disabled" >&2
    return 0
  fi
  if [ ! -x /usr/local/bin/crowdsec-agent ]; then
    echo "nsp: /usr/local/bin/crowdsec-agent missing — rebuild crowdsec image" >&2
    return 0
  fi
  (
    # Detach from parent HUP when entrypoint exec's docker_start / crowdsec.
    trap '' HUP
    while true; do
      echo "nsp: starting crowdsec-agent on :8091" >&2
      CROWDSEC_AGENT_TOKEN="$CROWDSEC_AGENT_TOKEN" HTTP_ADDR=":8091" \
        /usr/local/bin/crowdsec-agent >>/proc/1/fd/1 2>>/proc/1/fd/2 || true
      code=$?
      echo "nsp: crowdsec-agent exited code=$code — restarting in 2s" >&2
      sleep 2
    done
  ) &
  # Brief readiness wait (do not block CrowdSec boot for long).
  for _ in $(seq 1 20); do
    if wget -qO- --timeout=1 http://127.0.0.1:8091/health >/dev/null 2>&1 \
      || curl -fsS --max-time 1 http://127.0.0.1:8091/health >/dev/null 2>&1; then
      echo "nsp: crowdsec-agent healthy" >&2
      return 0
    fi
    sleep 0.25
  done
  echo "nsp: crowdsec-agent not healthy yet (will keep respawning)" >&2
}

apply_nsp_whitelist
start_crowdsec_agent

# Re-apply overrides after hub/collections settle — do NOT signal CrowdSec here.
# Foreground CrowdSec (daemonize: false) does not reload on HUP; HUP kills PID 1.
(
  trap '' HUP
  for _ in $(seq 1 60); do
    if [ -d /etc/crowdsec/scenarios ] && pgrep -x crowdsec >/dev/null 2>&1; then
      sleep 20
      apply_overrides
      break
    fi
    sleep 2
  done
) &

# PID 1 stays this script. CrowdSec runs as a child so detection apply can
# restart only the engine (REQ-IDS-017). Agent :8091 stays up across apply.
crowdsec_pid=0
stopping=0

stop_crowdsec_child() {
  if [ "$crowdsec_pid" -gt 0 ] && kill -0 "$crowdsec_pid" 2>/dev/null; then
    kill -TERM "$crowdsec_pid" 2>/dev/null || true
  fi
}

trap 'stopping=1; stop_crowdsec_child' TERM INT
trap 'stop_crowdsec_child' USR1
trap '' HUP

while [ "$stopping" -eq 0 ]; do
  echo "nsp: starting crowdsec via docker_start" >&2
  /docker_start.sh &
  crowdsec_pid=$!
  wait "$crowdsec_pid" || true
  crowdsec_pid=0
  if [ "$stopping" -eq 0 ]; then
    echo "nsp: crowdsec stopped — restarting in 1s" >&2
    sleep 1
  fi
done
