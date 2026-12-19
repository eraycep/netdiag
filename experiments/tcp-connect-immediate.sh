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
for command in unshare ip python3; do
  command -v "${command}" >/dev/null || { echo "${command} is required" >&2; exit 1; }
done
# This namespace disappears when its processes exit; host routes are untouched.
exec unshare --net -- bash -c 'set -e; ip link set lo up; exec python3 "$@"' _ \
  "${ROOT_DIR}/experiments/tcp_connect_immediate.py" "${NETDIAG_BIN}" \
  "${1:-${ROOT_DIR}}" "${ATTEMPTS:-20}" "${INTERVAL:-500ms}" "${STRICT:-0}"
