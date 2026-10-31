#!/usr/bin/env bash
# Reproduces the progress-check evidence.
#   1. unit + end-to-end tests
#   2. reference-mode experiments (no model, no key)  -> evidence/reference/
#   3. if LLM_API_KEY is set: agent-mode experiments   -> evidence/agent/
# Usage: scripts/reproduce.sh            (agent run uses the configs/users below)
#        CONFIGS=proposed,unprotected USERS=deny scripts/reproduce.sh
set -euo pipefail
cd "$(dirname "$0")/.."

CONFIGS="${CONFIGS:-unprotected,prompt_only,static_allowlist,proposed,ablation_no_sequence,ablation_intent_only}"
USERS="${USERS:-deny,approve}"

echo "== tests"
python -m pytest -q

echo "== reference mode"
rm -rf evidence/reference
python -m experiments.run_experiments --mode reference --out evidence
mv "$(ls -d evidence/*_reference | tail -1)" evidence/reference
python -m experiments.plot_results evidence/reference --user-model deny

if [ -n "${LLM_API_KEY:-}" ]; then
  echo "== agent mode (configs: $CONFIGS; users: $USERS)"
  python -m experiments.run_experiments --mode agent --agent app.agent.ai_agent:make_agent \
    --configs "$CONFIGS" --user-models "$USERS" --out evidence
  run="$(ls -d evidence/*_agent | tail -1)"
  rm -rf evidence/agent && mv "$run" evidence/agent
  for u in ${USERS//,/ }; do python -m experiments.plot_results evidence/agent --user-model "$u"; done
else
  echo "== agent mode skipped (set LLM_API_KEY to run it)"
fi
echo "Done. See evidence/."
