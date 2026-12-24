#!/usr/bin/env bash
# Launch the C1+P6 combined config across all 4 topologies (5 trials each), resumably.
# Idempotent: injects the c1p6 label into overnight_grid.sh if missing, then (re)starts
# a detached screen `c1p6` that resumes from output/c1p6_matrix markers.
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1

# 1) ensure the c1p6 label exists in the grid driver (idempotent)
python3 - <<'PY'
p="scripts/overnight_grid.sh"
s=open(p).read()
ch=False
if "C1P6 = dict(" not in s:
    s=s.replace("P6 = dict(p6_dag_scheduler=True)\n",
                'P6 = dict(p6_dag_scheduler=True)\nC1P6 = dict(p4_beam_search=True, p4_algo="mcts", p4_confidence_gate=True, p6_dag_scheduler=True)\n',1)
    ch=True
if 'label == "c1p6"' not in s:
    s=s.replace('if label == "p6": f.update(P6)\n',
                'if label == "p6": f.update(P6)\nif label == "c1p6": f.update(C1P6)\n',1)
    ch=True
if ch: open(p,"w").write(s); print("injected c1p6 into overnight_grid.sh")
else:  print("c1p6 already present")
PY

# 2) is it already finished? (all 4 envs x 5 trials done)
LOGDIR=output/c1p6_matrix
done=$(ls "$LOGDIR"/.done_* 2>/dev/null | wc -l)
if [ "$done" -ge 20 ]; then
  echo "c1p6 matrix already complete ($done/20); touching clean flag"
  touch "$LOGDIR"/c1p6_clean.done
  exit 0
fi

# 3) already running? don't double-launch
if screen -ls 2>/dev/null | grep -q '\.c1p6\b'; then
  echo "screen c1p6 already running ($done/20 done); leaving it"
  exit 0
fi

mkdir -p "$LOGDIR"
echo "launching c1p6 matrix: 4 envs x 5 trials ($done/20 already done) -> screen c1p6"
screen -dmS c1p6 bash -lc "cd '$PWD' && ONLY_CONFIGS='c1p6' TRIALS=5 RESUME='$LOGDIR' bash scripts/overnight_grid.sh > '$LOGDIR/c1p6.log' 2>&1; touch '$LOGDIR/c1p6_sweep.done'"
sleep 2
screen -ls 2>/dev/null | grep c1p6 && echo "OK: c1p6 screen up" || echo "WARN: screen not found"
