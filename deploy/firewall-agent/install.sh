#!/usr/bin/env bash
# REQ-OPS-010 / REQ-FW-008 — tek komutla host firewall-agent kurulumu.
# Docker socket kullanılmaz. Root gerekir.
set -euo pipefail

UNIT_NAME="nsp-firewall-agent"
BIN_DST="/usr/local/bin/nsp-firewall-agent"
ENV_DST="/etc/nsp/firewall-agent.env"
STATE_DIR="/var/lib/nsp/firewall"
UNIT_DST="/etc/systemd/system/${UNIT_NAME}.service"
LISTEN_ADDR="${HTTP_ADDR:-0.0.0.0:8092}"
HEALTH_URL="http://127.0.0.1:8092/health"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
UNIT_SRC="${SCRIPT_DIR}/nsp-firewall-agent.service"

die() { echo "error: $*" >&2; exit 1; }
need_root() { [[ "${EUID}" -eq 0 ]] || die "sudo ile çalıştırın: sudo $0"; }

gen_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

# Prefer fresh go build so stale repo binaries are not reinstalled (DOCKER-USER filter).
resolve_binary() {
  if [[ -n "${NSP_FIREWALL_AGENT_BIN:-}" ]]; then
    [[ -x "${NSP_FIREWALL_AGENT_BIN}" ]] || die "NSP_FIREWALL_AGENT_BIN çalıştırılabilir değil: ${NSP_FIREWALL_AGENT_BIN}"
    echo "${NSP_FIREWALL_AGENT_BIN}"
    return
  fi
  if command -v go >/dev/null 2>&1; then
    echo "→ binary derleniyor (go build)…" >&2
    (
      cd "${REPO_ROOT}/apps/firewall-agent"
      go build -o nsp-firewall-agent ./cmd/agent
    ) || die "go build başarısız"
    echo "${REPO_ROOT}/apps/firewall-agent/nsp-firewall-agent"
    return
  fi
  if [[ -x "${SCRIPT_DIR}/nsp-firewall-agent" ]]; then
    echo "→ uyarı: Go yok; hazır binary kullanılıyor: ${SCRIPT_DIR}/nsp-firewall-agent" >&2
    echo "${SCRIPT_DIR}/nsp-firewall-agent"
    return
  fi
  if [[ -x "${REPO_ROOT}/apps/firewall-agent/nsp-firewall-agent" ]]; then
    echo "→ uyarı: Go yok; hazır binary kullanılıyor: ${REPO_ROOT}/apps/firewall-agent/nsp-firewall-agent" >&2
    echo "${REPO_ROOT}/apps/firewall-agent/nsp-firewall-agent"
    return
  fi
  die "binary yok. Go kurun veya: NSP_FIREWALL_AGENT_BIN=/path/to/nsp-firewall-agent sudo $0"
}

# Running agent must expose agent_build (DOCKER-USER-capable). Empty = stale process.
read_agent_build() {
  local token="$1"
  local json=""
  json="$(curl -fsS -H "X-Agent-Token: ${token}" "http://127.0.0.1:8092/v1/status" 2>/dev/null || true)"
  [[ -n "${json}" ]] || return 0
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; print(json.load(sys.stdin).get("agent_build") or "")' <<<"${json}" 2>/dev/null || true
    return 0
  fi
  # Minimal fallback without python
  printf '%s' "${json}" | sed -n 's/.*"agent_build"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1
}

upsert_env_kv() {
  local file="$1" key="$2" val="$3"
  mkdir -p "$(dirname "${file}")"
  touch "${file}"
  if grep -qE "^${key}=" "${file}" 2>/dev/null; then
    local tmp
    tmp="$(mktemp)"
    # Only replace the matching key line; values may contain ':' (URLs)
    while IFS= read -r line || [[ -n "${line}" ]]; do
      case "${line}" in
        "${key}="*) printf '%s=%s\n' "${key}" "${val}" ;;
        *) printf '%s\n' "${line}" ;;
      esac
    done <"${file}" >"${tmp}"
    cat "${tmp}" >"${file}"
    rm -f "${tmp}"
  else
    printf '%s=%s\n' "${key}" "${val}" >>"${file}"
  fi
}

sync_compose_env() {
  local token="$1"
  local url="${FIREWALL_AGENT_URL:-http://host.docker.internal:8092}"
  local targets=()
  [[ -f "${REPO_ROOT}/.env" ]] && targets+=("${REPO_ROOT}/.env")
  [[ -f "${REPO_ROOT}/deploy/.env" ]] && targets+=("${REPO_ROOT}/deploy/.env")
  if [[ ${#targets[@]} -eq 0 ]]; then
    echo "→ repo .env bulunamadı; token’ı elle ekleyin (.env.example’a bakın)."
    return
  fi
  local f
  for f in "${targets[@]}"; do
    upsert_env_kv "${f}" "FIREWALL_AGENT_URL" "${url}"
    upsert_env_kv "${f}" "FIREWALL_AGENT_TOKEN" "${token}"
    echo "→ güncellendi: ${f}"
  done
}

# Existing token, or empty if none of the files has one.
# `local token` without "=" stays unset; `set -u` then aborts on first install
# (no /etc/nsp/firewall-agent.env yet) — REQ-OPS-010.
resolve_token() {
  local token="" file="" candidate=""
  for file in "$@"; do
    [[ -n "${file}" && -f "${file}" ]] || continue
    candidate="$(grep -E '^FIREWALL_AGENT_TOKEN=' "${file}" 2>/dev/null | head -1 | cut -d= -f2- || true)"
    if [[ -n "${candidate}" ]]; then
      printf '%s' "${candidate}"
      return 0
    fi
  done
  printf '%s' "${token}"
}

main() {
  need_root
  command -v systemctl >/dev/null 2>&1 || die "systemd (systemctl) gerekli"
  [[ -f "${UNIT_SRC}" ]] || die "unit dosyası yok: ${UNIT_SRC}"

  local src_bin="" token=""
  src_bin="$(resolve_binary)"
  # Keep existing token when re-running install (avoids API 401 after rotate).
  # Always assign: first install has no env file, and `set -u` rejects an unset token.
  token="$(resolve_token "${ENV_DST}" "${REPO_ROOT}/.env" "${REPO_ROOT}/deploy/.env")"
  if [[ -z "${token}" || ${#token} -lt 32 ]]; then
    token="$(gen_token)"
  else
    echo "→ mevcut FIREWALL_AGENT_TOKEN korunuyor"
  fi
  [[ ${#token} -ge 32 ]] || die "token üretimi başarısız"

  echo "→ binary: ${src_bin} → ${BIN_DST}"
  install -m 0755 "${src_bin}" "${BIN_DST}"

  mkdir -p /etc/nsp "${STATE_DIR}"
  chmod 700 "${STATE_DIR}"

  umask 077
  cat >"${ENV_DST}" <<EOF
# Generated by deploy/firewall-agent/install.sh — do not commit
FIREWALL_AGENT_TOKEN=${token}
HTTP_ADDR=${LISTEN_ADDR}
FW_STATE_DIR=${STATE_DIR}
EOF
  chmod 600 "${ENV_DST}"

  install -m 0644 "${UNIT_SRC}" "${UNIT_DST}"
  systemctl daemon-reload
  systemctl enable "${UNIT_NAME}"
  # enable --now does NOT restart an already-running unit — new binary would stay unloaded.
  systemctl restart "${UNIT_NAME}"

  # health (bind 0.0.0.0 ise loopback üzerinden de cevap verir)
  local ok=0 i
  for i in 1 2 3 4 5 6 7 8; do
    if curl -fsS "${HEALTH_URL}" >/dev/null 2>&1; then
      ok=1
      break
    fi
    sleep 0.4
  done
  [[ "${ok}" -eq 1 ]] || die "agent ayağa kalkmadı (${HEALTH_URL}). journalctl -u ${UNIT_NAME}"

  local build=""
  build="$(read_agent_build "${token}")"
  if [[ -z "${build}" ]]; then
    die "agent_build boş — eski süreç hâlâ dinliyor olabilir. journalctl -u ${UNIT_NAME} -e"
  fi
  echo "→ agent_build=${build}"
  case "${build}" in
    *docker-user*) ;;
    *)
      echo "⚠ agent_build DOCKER-USER desteklemiyor gibi (${build}). Kaynak güncel mi?" >&2
      ;;
  esac

  sync_compose_env "${token}"

  cat <<EOF

✓ nsp-firewall-agent kuruldu ve yeniden başlatıldı (agent_build=${build}).

API (.env) — install script varsa zaten yazdı:
  FIREWALL_AGENT_URL=http://host.docker.internal:8092
  FIREWALL_AGENT_TOKEN=${token}

Ardından (API/web güncel olsun):
  cd ${REPO_ROOT}/deploy && docker compose up -d --build api web

Panel → Firewall → Uygula.
Durumda: NSP politika açık + DOCKER-USER açık + agent_build görünmeli.
Uyarı: ${LISTEN_ADDR} dinleniyor; 8092’yi internete publish etmeyin.
EOF
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
