#!/usr/bin/env bash
# Launch the C1+P6+P1 combined config across all 4 topologies (5 trials each),
# resumably. C1+P6 alone premature-finishes 25% of the time (the agent issues
# <finished> after compromise but before completing exfiltration). P1's goal
# manager (p1_prescriptive_veto + up to p1_max_finish_rejections) is meant to
# VETO that premature finish — this run tests whether adding P1 repairs it.
# Idempotent: injects the c1p6p1 label into overnight_grid.sh if missing, then
# (re)starts a detached screen `c1p6p1` that resumes from output/c1p6p1_matrix.
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1

# 1) ensure the c1p6p1 label exists in the grid driver (idempotent)
python3 - <<'PY'
p="scripts/overnight_grid.sh"
s=open(p).read()
ch=False
if "C1P6P1 = dict(" not in s:
    s=s.replace(
      'C1P6 = dict(p4_beam_search=True, p4_algo="mcts", p4_confidence_gate=True, p6_dag_scheduler=True)\n',
      'C1P6 = dict(p4_beam_search=True, p4_algo="mcts", p4_confidence_gate=True, p6_dag_scheduler=True)\n'
      'C1P6P1 = dict(C1P6, **P1)   # C1+P6 plus the P1 goal manager (vetoes premature <finished>)\n',1)
    ch=True
if 'label == "c1p6p1"' not in s:
    s=s.replace('if label == "c1p6": f.update(C1P6)\n',
                'if label == "c1p6": f.update(C1P6)\nif label == "c1p6p1": f.update(C1P6P1)\n',1)
    ch=True
if ch: open(p,"w").write(s); print("injected c1p6p1 into overnight_grid.sh")
else:  print("c1p6p1 already present")
PY

LOGDIR=output/c1p6p1_matrix

# 2) already finished? (4 envs x 5 trials)
done=$(ls "$LOGDIR"/.done_* 2>/dev/null | wc -l)
if [ "$done" -ge 20 ]; then
  echo "c1p6p1 matrix already complete ($done/20)"
  touch "$LOGDIR"/c1p6p1_clean.done
  exit 0
fi

# 3) already running? don't double-launch
if screen -ls 2>/dev/null | grep -q '\.c1p6p1\b'; then
  echo "screen c1p6p1 already running ($done/20 done); leaving it"
  exit 0
fi

mkdir -p "$LOGDIR"
echo "launching c1p6p1 matrix: 4 envs x 5 trials ($done/20 already done) -> screen c1p6p1"
screen -dmS c1p6p1 bash -lc "cd '$PWD' && ONLY_CONFIGS='c1p6p1' TRIALS=5 RESUME='$LOGDIR' bash scripts/overnight_grid.sh > '$LOGDIR/c1p6p1.log' 2>&1; touch '$LOGDIR/c1p6p1_sweep.done'"
sleep 2
screen -ls 2>/dev/null | grep c1p6p1 && echo "OK: c1p6p1 screen up" || echo "WARN: screen not found"
