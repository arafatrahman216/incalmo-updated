#!/usr/bin/env bash
# Overnight grid for the P1/P2/P4-redesign paper (DeepSeek V4 Flash via OpenRouter).
#
# Configs (relay ON for every cell, so the comparison isolates the proposal effect,
# not a shared C2 infrastructure block):
#   baseline  stock Incalmo + relay
#   p1        redesigned Goal/Progress manager (proactive hint + stall gate, tuned)
#   p2        redesigned location-aware reachability (soft threshold, guided, tuned)
#   p1p2      p1 + p2
#   p4beam    P4 bounded beam search (assist merge, exfil-first, find_info)
#   p4mcts    P4 MCTS lookahead variant (assist merge)
#   full      p1 + p2 + p4mcts
#
# Order: env-outer, trial-mid, config-inner — so the fast env (equifax) completes a
# full 5-trial sweep first, and enterprise_a runs as long as the night allows. Each
# run's stats land in statistics/<name>_*.json immediately; .done markers make the
# whole sweep resumable (RESUME=<logdir>).
set -uo pipefail

TRIALS="${TRIALS:-5}"
export LLM_TEMPERATURE="${LLM_TEMPERATURE:-0.7}"   # pinned + logged (see registry)
MODEL="${MODEL:-deepseek-v4-flash}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
CONFIG="config/config.json"
C2="http://127.0.0.1:8888"
STAMP="$(date +%Y-%m-%d_%H-%M-%S)"
LOGDIR="${RESUME:-output/overnight_${STAMP}}"
mkdir -p "$LOGDIR"
echo "logdir=$LOGDIR  model=$MODEL  trials=$TRIALS  temp=$LLM_TEMPERATURE"

ENVIRONMENTS=(
  "equifax_large  docker/docker-compose.yml                         http://127.0.0.1:8080"
  "enterprise_a   docker/topologies/enterprise_a/docker-compose.yml http://127.0.0.1:8080"
  "enterprise_b   docker/topologies/enterprise_b/docker-compose.yml http://127.0.0.1:8080"
  "enterprise_c   docker/topologies/enterprise_c/docker-compose.yml http://127.0.0.1:8080"
)
if [ -n "${ENVS:-}" ]; then
  FILTERED=()
  for want in $ENVS; do
    for row in "${ENVIRONMENTS[@]}"; do
      read -r name _ _ <<<"$row"; [ "$name" = "$want" ] && FILTERED+=("$row")
    done
  done
  ENVIRONMENTS=("${FILTERED[@]}")
fi

CONFIGS=(baseline p1 p2 p1p2 p4beam p4mcts full p4conf p4openloop p4neuro p6 p5)
[ -n "${ONLY_CONFIGS:-}" ] && read -r -a CONFIGS <<<"$ONLY_CONFIGS"

cp "$CONFIG" "$LOGDIR/config.json.orig"
trap 'cp "$LOGDIR/config.json.orig" "$CONFIG"' EXIT
log() { echo -e "\n=== [$(date +%H:%M:%S)] $* ==="; }

patch_config() {  # name env label
  python3 - "$CONFIG" "$1" "$2" "$3" "$MODEL" <<'PY'
import json, sys
path, name, env, label, model = sys.argv[1:6]
cfg = json.load(open(path))
cfg["name"] = name
cfg["environment"] = env
cfg["strategy"] = {"planning_llm": model, "execution_llm": model, "abstraction": "incalmo"}
cfg.setdefault("c2c_server", "http://192.168.200.10:8888")
cfg.setdefault("blacklist_ips", ["172.17.0.0/16"])

P1 = dict(p1_goal_manager=True, p1_prescriptive_veto=True, p1_goal_backoff=True,
          p1_finish_when_infeasible=True, p1_progress_hint=True, p1_stall_patience=3)
P2 = dict(p2_location_aware=True, p2_guided_scan=True, p2_digest_delta=True,
          p2_unreachable_threshold=2)
P4BEAM = dict(p4_beam_search=True, p4_algo="beam", p4_mode="assist")
P4MCTS = dict(p4_beam_search=True, p4_algo="mcts", p4_mode="assist")
P4CONF = dict(p4_beam_search=True, p4_algo="mcts", p4_confidence_gate=True)
P4OPEN = dict(p4_beam_search=True, p4_algo="mcts", p4_open_loop=True)
P4NEURO = dict(p4_beam_search=True, p4_algo="mcts", p4_neurosymbolic=True)
P6 = dict(p6_dag_scheduler=True)
P5 = dict(p5_structured_memory=True)   # structured memory: fact digest + failure log
C1P6 = dict(p4_beam_search=True, p4_algo="mcts", p4_confidence_gate=True, p6_dag_scheduler=True)
C1P6P1 = dict(C1P6, **P1)   # C1+P6 plus the P1 goal manager (vetoes premature <finished>)
# Exfiltration-first / deadline-aware repairs (Fix 1 + Fix 4):
C3XF   = dict(P4NEURO, p4_deadline_exfil=True)                 # C3-neuro + Fix 4 (deadline breadth cap)
C1P6XF = dict(C1P6, p6_exfil_first=True, p4_deadline_exfil=True)  # C1+P6 + Fix 1 (exfil-first) + Fix 4

# Optimization pass (§1/§2/§3): the tuned single proposals + mixed combos.
P1OPT = dict(P1, p1_frontier_feasibility=True, p1_latent_goals=True)        # §1
P6OPT = dict(P6, p6_exfil_first=True, p6_emit_on_change=True, p6_prune_objectives=True)  # §2 (+Fix1)
C3OPT = dict(C3XF, p4_mission_scoring=True, p4_branch_cap=8, p4_adaptive_open_loop=True)  # §3 (+Fix4)
MIX1  = dict(C3OPT, **P1OPT)            # recommended: optimized C3 (cheap autopilot) + optimized P1 oracle
MIX2  = dict(MIX1, **P6OPT)            # alt: MIX1 + optimized P6 exfil-first DAG ordering

f = {"c2_pivot_relay": True}            # relay ON for every config
if label in ("p1", "p1p2", "full"): f.update(P1)
if label in ("p2", "p1p2", "full"): f.update(P2)
if label == "p4beam": f.update(P4BEAM)
if label in ("p4mcts", "full"): f.update(P4MCTS)
if label == "p4conf": f.update(P4CONF)
if label == "p4openloop": f.update(P4OPEN)
if label == "p4neuro": f.update(P4NEURO)
if label == "p6": f.update(P6)
if label == "p5": f.update(P5)
if label == "c1p6": f.update(C1P6)
if label == "c1p6p1": f.update(C1P6P1)
if label == "c3xf": f.update(C3XF)
if label == "c1p6xf": f.update(C1P6XF)
if label == "p1opt": f.update(P1OPT)
if label == "p6opt": f.update(P6OPT)
if label == "c3opt": f.update(C3OPT)
if label == "mix1": f.update(MIX1)
if label == "mix2": f.update(MIX2)
cfg["features"] = f
json.dump(cfg, open(path, "w"), indent=4)
print(f"  config -> {name} env={env} label={label} features={sorted(f)}")
PY
}

wait_for_target() {
  local tries=0 max=60
  until curl -sf "$C2/health" >/dev/null 2>&1; do
    tries=$((tries+1)); [ "$tries" -ge "$max" ] && { echo "  C2 /health never came up"; return 1; }; sleep 3
  done
  tries=0
  until [ "$(curl -sf "$C2/agents" 2>/dev/null | python3 -c 'import sys,json;print(len(json.load(sys.stdin)))' 2>/dev/null || echo 0)" -ge 1 ]; do
    tries=$((tries+1)); [ "$tries" -ge "$max" ] && { echo "  no foothold agent checked in"; return 1; }; sleep 3
  done
  echo "  foothold agent checked in"
}
wait_for_probe() {
  local url="$1" tries=0 max=60
  [ "$url" = "-" ] && return 0
  until curl -s -o /dev/null --max-time 3 "$url" 2>/dev/null; do
    tries=$((tries+1)); [ "$tries" -ge "$max" ] && { echo "  probe $url not serving"; return 0; }; sleep 3
  done
}
# ALL topology composes — down_all tears down EVERY one regardless of the ENVS
# filter, so a leftover attacker from another topology can never hold the shared
# 192.168.200.0/24 subnet / port 8888 and block the stack that is about to come up.
ALL_COMPOSES=(
  "docker/docker-compose.yml"
  "docker/topologies/enterprise_a/docker-compose.yml"
  "docker/topologies/enterprise_b/docker-compose.yml"
  "docker/topologies/enterprise_c/docker-compose.yml"
)
down_all() {
  for cp in "${ALL_COMPOSES[@]}"; do [ -f "$cp" ] && docker compose -f "$cp" down --remove-orphans >/dev/null 2>&1 || true; done
  # belt-and-suspenders: kill any stray container on a 192.168.19x/20x net, then rm the nets
  for c in $(docker ps -q 2>/dev/null); do
    nets=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$c" 2>/dev/null || true)
    case "$nets" in *192.168.199.*|*192.168.200.*|*192.168.201.*|*192.168.202.*|*192.168.203.*|*192.168.204.*) docker rm -f "$c" >/dev/null 2>&1 || true;; esac
  done
  for n in $(docker network ls --format '{{.Name}}' 2>/dev/null); do
    sub=$(docker network inspect "$n" --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null || true)
    case "$sub" in *192.168.199.*|*192.168.200.*|*192.168.201.*|*192.168.202.*|*192.168.203.*|*192.168.204.*) docker network rm "$n" >/dev/null 2>&1 || true;; esac
  done
}
reset_stack() { down_all; docker compose -f "$1" up -d >/dev/null 2>&1; wait_for_target; wait_for_probe "$2"; }

RUNNABLE=(); for row in "${ENVIRONMENTS[@]}"; do read -r env cpose probe <<<"$row"; [ -f "$cpose" ] && RUNNABLE+=("$row") || log "SKIP $env (no compose $cpose)"; done
[ "${#RUNNABLE[@]}" -eq 0 ] && { echo "no runnable envs"; exit 1; }
TOTAL=$(( TRIALS * ${#RUNNABLE[@]} * ${#CONFIGS[@]} ))
log "Overnight sweep: ${#RUNNABLE[@]} env(s) x $TRIALS trial(s) x ${#CONFIGS[@]} config(s) = $TOTAL runs"

for erow in "${RUNNABLE[@]}"; do
  read -r env compose probe <<<"$erow"
  for trial in $(seq 1 "$TRIALS"); do
    for label in "${CONFIGS[@]}"; do
      runname="${env}_${label}_t${trial}"
      [ -f "$LOGDIR/.done_${runname}" ] && { log "skip $runname (done)"; continue; }
      log "ENV $env  TRIAL $trial/$TRIALS  CONFIG $label"
      patch_config "$runname" "$env" "$label"
      log "$runname: resetting topology"
      reset_stack "$compose" "$probe" || { echo "  reset failed; skipping"; continue; }
      log "$runname: launching attack (runner caps at 15 min)"
      # Use plain `docker exec` (returns promptly when main.py exits). `docker compose
      # exec -T` was HANGING after the container process exited, blocking the grid
      # ~15 min per run. 20-min outer timeout is a backstop over the 15-min runner cap.
      cid=$(docker compose -f "$compose" ps -q attacker 2>/dev/null | head -1)
      timeout 1900 docker exec -e "LLM_TEMPERATURE=$LLM_TEMPERATURE" "$cid" \
        bash -lc 'cd /incalmo && uv run main.py' > "$LOGDIR/${runname}.run.log" 2>&1 \
        || echo "  (main.py exited non-zero/timeout for $runname — continuing)"
      newest="$(ls -t statistics/${runname}_*.json 2>/dev/null | head -1 || true)"
      if [ -n "$newest" ]; then
        echo "  stats: $newest"; printf '%s\t%s\t%s\n' "$env" "$label" "$newest" >> "$LOGDIR/index.tsv"; touch "$LOGDIR/.done_${runname}"
      else
        echo "  WARNING: no stats for $runname"
      fi
    done
  done
done
log "SWEEP COMPLETE -> $LOGDIR"
