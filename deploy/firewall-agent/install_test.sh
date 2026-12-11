#!/usr/bin/env bash
# REQ-OPS-010 — install.sh token resolution under `set -u` (first install).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=install.sh
source "${SCRIPT_DIR}/install.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

long_a="$(printf 'a%.0s' {1..32})"
long_b="$(printf 'b%.0s' {1..32})"
long_c="$(printf 'c%.0s' {1..32})"

# First install: no env files. Must not abort with "token: unbound variable".
out="$(resolve_token "${tmp}/missing-agent.env" "${tmp}/missing-repo.env" "${tmp}/missing-deploy.env")"
[[ -z "${out}" ]] || fail "expected empty token when no files exist, got: ${out}"

printf 'FIREWALL_AGENT_TOKEN=%s\n' "${long_a}" >"${tmp}/agent.env"
printf 'OTHER=1\nFIREWALL_AGENT_TOKEN=%s\n' "${long_b}" >"${tmp}/repo.env"
printf 'FIREWALL_AGENT_TOKEN=%s\n' "${long_c}" >"${tmp}/deploy.env"

out="$(resolve_token "${tmp}/agent.env" "${tmp}/repo.env" "${tmp}/deploy.env")"
[[ "${out}" == "${long_a}" ]] || fail "agent env should win, got: ${out}"

out="$(resolve_token "${tmp}/missing-agent.env" "${tmp}/repo.env" "${tmp}/deploy.env")"
[[ "${out}" == "${long_b}" ]] || fail "repo .env should be used when agent env is missing, got: ${out}"

printf 'FIREWALL_AGENT_TOKEN=\n' >"${tmp}/empty.env"
out="$(resolve_token "${tmp}/empty.env" "${tmp}/missing-repo.env" "${tmp}/deploy.env")"
[[ "${out}" == "${long_c}" ]] || fail "empty agent token should fall through to deploy .env, got: ${out}"

bash -n "${SCRIPT_DIR}/install.sh"

echo "ok: install token resolution (set -u, first install)"
