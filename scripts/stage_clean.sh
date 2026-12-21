#!/bin/bash
cd ~/incalmo
while ! grep -q "SWEEP COMPLETE -> output/matrix_b" output/matrix_b.keeper.log 2>/dev/null; do sleep 120; done
CONFIGS="baseline p1 p2 p1p2 p4beam p4mcts full p4conf p4openloop p4neuro p6"
for pass in 1 2 3 4; do
  bad=0
  for env in enterprise_c enterprise_b; do
    LD=output/matrix_${env#enterprise_}
    for cfg in $CONFIGS; do for t in 1 2 3 4 5; do
      rn="${env}_${cfg}_t${t}"; s=$(ls -t statistics/${rn}_*.json 2>/dev/null | head -1); [ -z "$s" ] && continue
      h=$(python3 -c "import json;print(json.load(open(\"$s\"))[\"progress\"][\"hosts_infected\"])" 2>/dev/null || echo 1)
      [ "$h" = "0" ] && { rm -f "$LD/.done_$rn"; bad=$((bad+1)); }
    done; done
  done
  echo "[clean] pass $pass: $bad infra-fail" >> output/matrix_clean.log
  [ "$bad" = "0" ] && break
  ENVS="enterprise_c" TRIALS=5 MODEL=deepseek-v4-flash RESUME=output/matrix_c LLM_TEMPERATURE=0.7 bash scripts/overnight_grid.sh >> output/matrix_c.keeper.log 2>&1
  ENVS="enterprise_b" TRIALS=5 MODEL=deepseek-v4-flash RESUME=output/matrix_b LLM_TEMPERATURE=0.7 bash scripts/overnight_grid.sh >> output/matrix_b.keeper.log 2>&1
done
touch output/matrix_bc_clean.done
