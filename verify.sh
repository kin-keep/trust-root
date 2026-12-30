#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

./parity.sh
npm ci --ignore-scripts --silent
node ./cryptography.mjs

echo "All trust root checks passed."
