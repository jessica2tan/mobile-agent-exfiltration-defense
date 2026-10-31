#!/usr/bin/env bash
# Builds the submission zip from the committed project (source, README, evidence, docs).
# Commit your latest evidence first: uncommitted files are not included.
# Usage: scripts/package.sh [output.zip]
set -euo pipefail
cd "$(dirname "$0")/.."
out="${1:-../mobile-agent-exfiltration-defense-progress-check.zip}"
git archive --format=zip --prefix=mobile-agent-exfiltration-defense/ -o "$out" HEAD
echo "Wrote $out"
