#!/usr/bin/env bash
set -euo pipefail

# Pre-build interactive roller for RabbitPot.
# Rolls random decoys until you confirm, then writes decoys.yaml, docker-compose.yml,
# and .env.example without building or starting containers.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -x "${ROOT_DIR}/rabbitpot" ]]; then
  BIN=("${ROOT_DIR}/rabbitpot")
else
  BIN=(go run "${ROOT_DIR}/cmd/rabbitpot")
fi

SUBNET="${SUBNET:-}"
POOL="${POOL:-}"
GATEWAY="${GATEWAY:-}"
PARENT="${PARENT:-ovs_eth0}"
COUNT="${COUNT:-6}"
NAS_MODE="${NAS_MODE:-auto}"
OUT_DIR="${OUT_DIR:-${ROOT_DIR}}"
SCAN_FLAG="--scan=false"

if [[ -z "${SUBNET}" ]]; then
  read -r -p "LAN subnet (e.g. 192.168.1.0/24): " SUBNET
fi
if [[ -z "${POOL}" ]]; then
  read -r -p "Candidate IP pool (e.g. 192.168.1.120-192.168.1.240, empty=upper half): " POOL
fi
if [[ -z "${GATEWAY}" ]]; then
  read -r -p "Gateway IP to exclude (e.g. 192.168.1.1, optional): " GATEWAY
fi
read -r -p "Host NIC parent [${PARENT}]: " input_parent
PARENT="${input_parent:-${PARENT}}"
read -r -p "Decoy count [${COUNT}]: " input_count
COUNT="${input_count:-${COUNT}}"
read -r -p "NAS mode (auto|bait|synology|qnap) [${NAS_MODE}]: " input_nas
NAS_MODE="${input_nas:-${NAS_MODE}}"
read -r -p "Run one-time read-only LAN scan to avoid collisions & align NAS? [y/N]: " input_scan
case "${input_scan}" in
  y|Y|yes|YES) SCAN_FLAG="--scan=true" ;;
  *) SCAN_FLAG="--scan=false" ;;
esac

ARGS=(
  --subnet "${SUBNET}"
  --parent "${PARENT}"
  --count "${COUNT}"
  --nas "${NAS_MODE}"
  --out "${OUT_DIR}"
  "${SCAN_FLAG}"
)
[[ -n "${POOL}" ]] && ARGS+=(--pool "${POOL}")
[[ -n "${GATEWAY}" ]] && ARGS+=(--gateway "${GATEWAY}")

while true; do
  SEED="$(date +%s)$((RANDOM))"
  echo
  "${BIN[@]}" init "${ARGS[@]}" --seed "${SEED}" --dry-run
  echo
  read -r -p "[y] Confirm & write config  [r] Re-roll  [q] Quit: " choice
  case "${choice}" in
    y|Y)
      "${BIN[@]}" init "${ARGS[@]}" --seed "${SEED}"
      echo
      echo "Locked seed=${SEED}. Edit ${OUT_DIR}/decoys.yaml if needed, then run:"
      echo "  ${BIN[*]} render --config ${OUT_DIR}/decoys.yaml --out ${OUT_DIR}"
      echo "  docker compose -f ${OUT_DIR}/docker-compose.yml build"
      echo "  docker compose -f ${OUT_DIR}/docker-compose.yml up -d"
      break
      ;;
    r|R|"")
      continue
      ;;
    q|Q)
      echo "Cancelled. No files written."
      exit 0
      ;;
    *)
      echo "Please choose y, r, or q."
      ;;
  esac
done
