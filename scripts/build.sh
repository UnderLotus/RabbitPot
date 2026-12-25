#!/usr/bin/env bash
set -euo pipefail

# Build-time wrapper: if decoys.yaml exists, perform a fresh LAN conflict check
# and re-roll only colliding IP/MAC entries before building the container image.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${OUT_DIR:-${ROOT_DIR}}"
CONFIG_PATH="${CONFIG_PATH:-${OUT_DIR}/decoys.yaml}"
IMAGE="${IMAGE:-ghcr.io/underlotus/rabbitpot:latest}"

if [[ -x "${ROOT_DIR}/rabbitpot" ]]; then
  BIN=("${ROOT_DIR}/rabbitpot")
else
  BIN=(go run "${ROOT_DIR}/cmd/rabbitpot")
fi

if [[ -f "${CONFIG_PATH}" ]]; then
  echo "Checking ${CONFIG_PATH} for live LAN IP/MAC conflicts..."
  "${BIN[@]}" check --config "${CONFIG_PATH}" --out "${OUT_DIR}" --image "${IMAGE}" --fix
else
  echo "No ${CONFIG_PATH} found; skipping conflict check (run ./scripts/roll.sh first to generate decoys)."
fi

echo
echo "Building ${IMAGE}..."
docker build -t "${IMAGE}" "${ROOT_DIR}"

echo
echo "Build complete. Next: copy .env.example to .env (if not yet configured), then run:"
echo "  docker compose -f ${OUT_DIR}/docker-compose.yml up -d"
