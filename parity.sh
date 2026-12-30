#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob

cd "$(dirname "${BASH_SOURCE[0]}")"

TRUST_BASE_URL="$(jq -er '.trustBaseUrl' trust-root.json)"
TRUST_BASE_URL="${TRUST_BASE_URL%/}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

artifacts=(
  ".well-known/did.jsonl"
  ".well-known/did-configuration.json"
  ".well-known/pgp-key.txt"
  ".well-known/security.txt"
  "whois.vp"
  status/[0-9]*
  signatures/*.asc
)

echo "Checking byte-for-byte HTTPS parity against ${TRUST_BASE_URL}..."
for rel in "${artifacts[@]}"; do
  curl -fsSL --proto =https "${TRUST_BASE_URL}/${rel}" -o "${WORK_DIR}/live_artifact"
  diff -u "${rel}" "${WORK_DIR}/live_artifact" || { echo "ERROR: Byte-for-byte mismatch for ${rel}" >&2; exit 1; }
done
echo "Parity OK (${#artifacts[@]} artifacts match byte-for-byte)."
