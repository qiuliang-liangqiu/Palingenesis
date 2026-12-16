#!/usr/bin/env bash
set -euo pipefail
export TEAM_ROOT="${TEAM_ROOT:-$HOME/.pi/agent/teams-run-$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$TEAM_ROOT"
export EVAL_CLEANROOM=1
export TBENCH_TRIAGE="${TBENCH_TRIAGE:-0}"
export TEAM_AUTO_NEXT="${TEAM_AUTO_NEXT:-1}"
echo "[eval_clean] TEAM_ROOT=$TEAM_ROOT"
echo "[eval_clean] cleanroom=1 triage=$TBENCH_TRIAGE auto_next=$TEAM_AUTO_NEXT"
for _ in 1 2 3; do
  python "$HOME/.pi/agent/bin/team_pool.py" next --start
done
