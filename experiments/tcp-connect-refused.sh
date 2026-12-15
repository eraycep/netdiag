#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "this experiment must run as root" >&2
  exit 1
fi
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
NETDIAG_BIN=${NETDIAG_BIN:-"${ROOT_DIR}/bin/netdiag"}
if [[ ! -x ${NETDIAG_BIN} ]]; then
  echo "run 'make build' first or set NETDIAG_BIN" >&2
  exit 1
fi
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
exec python3 "${ROOT_DIR}/experiments/tcp_connect_refused.py" \
  "${NETDIAG_BIN}" "${1:-${ROOT_DIR}}" "${ATTEMPTS:-20}" "${INTERVAL:-500ms}" "${STRICT:-0}"
