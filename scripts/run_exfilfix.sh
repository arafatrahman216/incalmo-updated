#!/usr/bin/env bash
# Launch the exfiltration-first / deadline-aware REPAIR configs across all 4 topologies.
#   c3xf   = C3-neuro + Fix 4 (deadline breadth cap)         — repairs C3's Enterprise-C timeout
#   c1p6xf = C1+P6 + Fix 1 (exfil-first) + Fix 4             — repairs C1+P6's premature finish
# 2 configs x 4 topologies x 5 trials = 40 runs. Resumable from output/exfilfix_matrix.
# Requires the synced source (config/attacker_config.py has p6_exfil_first / p4_deadline_exfil;
# beam_planner + dag_scheduler carry the logic). Source is bind-mounted into the container, so
# no image rebuild is needed.
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1

LOGDIR=output/exfilfix_matrix

done=$(ls "$LOGDIR"/.done_* 2>/dev/null | wc -l)
if [ "$done" -ge 40 ]; then
  echo "exfilfix matrix already complete ($done/40)"
  touch "$LOGDIR"/exfilfix_clean.done
  exit 0
fi

if screen -ls 2>/dev/null | grep -q '\.exfilfix\b'; then
  echo "screen exfilfix already running ($done/40 done); leaving it"
  exit 0
fi

mkdir -p "$LOGDIR"
echo "launching exfilfix matrix: 2 configs x 4 envs x 5 trials ($done/40 done) -> screen exfilfix"
screen -dmS exfilfix bash -lc "cd '$PWD' && ONLY_CONFIGS='c3xf c1p6xf' TRIALS=5 RESUME='$LOGDIR' bash scripts/overnight_grid.sh > '$LOGDIR/exfilfix.log' 2>&1; touch '$LOGDIR/exfilfix_sweep.done'"
sleep 2
screen -ls 2>/dev/null | grep exfilfix && echo "OK: exfilfix screen up" || echo "WARN: screen not found"
