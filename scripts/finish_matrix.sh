#!/bin/bash
# Single sequential finisher: re-run only infra-failed (0-host) or missing cells,
# ONE topology at a time (never concurrent), until both topologies are fully real.
cd ~/incalmo
CFGS="baseline p1 p2 p1p2 p4beam p4mcts full p4conf p4openloop p4neuro p6"
clear_bad(){  # $1=env ; removes .done for bad cells, prints count
python3 - "$1" <<PY
import json,glob,os,re,sys
env=sys.argv[1]; LD="output/matrix_"+env.split("_")[1]
pat=re.compile(env+r"_(baseline|p1p2|p1|p2|p4beam|p4mcts|full|p6|p4conf|p4openloop|p4neuro)_t(\d)_deepseek")
best={}
for f in glob.glob(os.path.expanduser("~/incalmo/statistics/"+env+"_*.json")):
    m=pat.search(os.path.basename(f))
    if not m: continue
    k=(m.group(1),int(m.group(2))); ts=os.path.basename(f).split("flash_")[-1]
    if k not in best or ts>best[k][0]: best[k]=(ts,f)
bad=0
for cfg in "baseline p1 p2 p1p2 p4beam p4mcts full p4conf p4openloop p4neuro p6".split():
  for t in range(1,6):
    ok=False
    if (cfg,t) in best:
      try: ok=json.load(open(best[(cfg,t)][1]))["progress"]["hosts_infected"]>0
      except: ok=False
    if not ok:
      os.system("rm -f %s/.done_%s_%s_t%d"%(LD,env,cfg,t)); bad+=1
print(bad)
PY
}
for pass in $(seq 1 8); do
  tot=0
  for env in enterprise_c enterprise_b; do
    bad=$(clear_bad $env)
    echo "[finish] pass $pass $env: $bad bad" >> output/matrix_finish.log
    tot=$((tot+bad))
    [ "$bad" -gt 0 ] && ENVS="$env" TRIALS=5 MODEL=deepseek-v4-flash RESUME=output/matrix_${env#enterprise_} LLM_TEMPERATURE=0.7 bash scripts/overnight_grid.sh >> output/matrix_${env#enterprise_}.keeper.log 2>&1
  done
  [ "$tot" = "0" ] && break
done
touch output/matrix_bc_clean.done
echo "[finish] COMPLETE" >> output/matrix_finish.log
