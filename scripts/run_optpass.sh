#!/usr/bin/env bash
# Post-optimization test sweep (§1/§2/§3 pass) across all 4 topologies.
#   p1opt = P1 + frontier-feasibility + latent-goals          (§1)
#   p6opt = P6 + exfil-first + emit-on-change + prune         (§2, +Fix1)
#   c3opt = C3-neuro + Fix4 + mission-scoring + branch-cap + adaptive-open-loop  (§3)
#   mix1  = c3opt + p1opt   (lead combo: cheap autopilot + robust oracle)
#   mix2  = mix1 + p6opt    (alt: + explicit exfil-first DAG ordering)
# 5 configs x 4 topologies x 5 trials = 100 runs. Resumable from output/optpass_matrix.
# Needs the synced source (new flags in config/attacker_config.py + logic in beam_planner/
# goal_manager/dag_scheduler/llm_strategy). Source is bind-mounted -> no image rebuild.
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1

LOGDIR=output/optpass_matrix
TARGET=100

done=$(ls "$LOGDIR"/.done_* 2>/dev/null | wc -l)
if [ "$done" -ge "$TARGET" ]; then
  echo "optpass matrix already complete ($done/$TARGET)"
  touch "$LOGDIR"/optpass_clean.done
  exit 0
fi

if screen -ls 2>/dev/null | grep -q '\.optpass\b'; then
  echo "screen optpass already running ($done/$TARGET done); leaving it"
  exit 0
fi

mkdir -p "$LOGDIR"
echo "launching optpass matrix: 5 configs x 4 envs x 5 trials ($done/$TARGET done) -> screen optpass"
screen -dmS optpass bash -lc "cd '$PWD' && ONLY_CONFIGS='p1opt p6opt c3opt mix1 mix2' TRIALS=5 RESUME='$LOGDIR' bash scripts/overnight_grid.sh > '$LOGDIR/optpass.log' 2>&1; touch '$LOGDIR/optpass_sweep.done'"
sleep 2
screen -ls 2>/dev/null | grep optpass && echo "OK: optpass screen up" || echo "WARN: screen not found"
