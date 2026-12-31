#!/usr/bin/env bash
# Re-run after the recon-ownership fix (find_information boosted when no data discovered).
# c3opt (regression check) + mix1 + mix2 across all 4 topologies. 3 x 4 x 5 = 60 runs.
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1
LOGDIR=output/optpass2_matrix; TARGET=60
done=$(ls "$LOGDIR"/.done_* 2>/dev/null | wc -l)
[ "$done" -ge "$TARGET" ] && { echo "optpass2 complete ($done/$TARGET)"; exit 0; }
screen -ls 2>/dev/null | grep -q '\.optpass2\b' && { echo "optpass2 already running ($done/$TARGET)"; exit 0; }
mkdir -p "$LOGDIR"
echo "launching optpass2: 3 configs x 4 envs x 5 trials ($done/$TARGET) -> screen optpass2"
screen -dmS optpass2 bash -lc "cd '$PWD' && ONLY_CONFIGS='c3opt mix1 mix2' TRIALS=5 RESUME='$LOGDIR' bash scripts/overnight_grid.sh > '$LOGDIR/optpass2.log' 2>&1; touch '$LOGDIR/optpass2_sweep.done'"
sleep 2
screen -ls 2>/dev/null | grep optpass2 && echo "OK: optpass2 up" || echo "WARN: no screen"
