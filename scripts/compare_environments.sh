#!/usr/bin/env bash
# Compare configs ACROSS MULTIPLE ENVIRONMENTS / TOPOLOGIES (not just equifax),
# so a proposal's win is shown to GENERALIZE rather than be overfit to one map.
#
# For every (trial, environment, config) it: brings up THAT environment's docker
# topology to a clean state, waits for the attacker foothold (and the env's probe
# target) to be ready, patches config/config.json (name + environment + feature
# flags), runs the full LLM attack inside the attacker container, and collects
# that run's statistics/*.json. Loops are INTERLEAVED (trial outer, env middle,
# config inner) so time/API drift spreads evenly across every cell. At the end it
# prints a per-run table, a per-(environment x config) averaged table using the
# NORMALIZED metrics (mission_score, compromise/exfil scores, repeated_failures,
# termination taxonomy), and a per-environment "winning config" summary.
#
# -----------------------------------------------------------------------------
# IMPORTANT — topology availability:
#   Only the `equifax` topology ships with a docker-compose file in this repo
#   (docker/docker-compose.yml; equifax_small/medium/large all use it). The other
#   environments in config.attacker_config.Environment (enterprise_a/_b, ics,
#   ring) have NO local topology yet. This script is topology-aware: each row in
#   the ENVIRONMENTS table maps an env name -> its compose file -> a readiness
#   probe URL. Rows whose compose file is MISSING are SKIPPED with a warning, so
#   the script runs whatever exists today and is ready for more the moment you add
#   docker/topologies/<env>.yml. See scripts/README or the proposal fixtures for
#   how to craft a new topology; also add its ground truth to GROUND_TRUTH in
#   incalmo/core/services/statistics_service.py so its normalized scores populate.
# -----------------------------------------------------------------------------
#
# Requirements: .env at repo root has GOOGLE_API_KEY; docker compose available.
# Usage:  cd <repo root> && ./scripts/compare_environments.sh [TRIALS]   (default 1)
#         TRIALS=3 ./scripts/compare_environments.sh
#         ENVS="equifax_large enterprise_a" ./scripts/compare_environments.sh 2
set -euo pipefail

# --- config ------------------------------------------------------------------
TRIALS="${1:-${TRIALS:-1}}"   # number of runs per (env, config)
# Pin Gemini temperature for reproducibility (0 = deterministic-ish).
export LLM_TEMPERATURE="${LLM_TEMPERATURE:-0}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
CONFIG="config/config.json"
C2="http://127.0.0.1:8888"
STAMP="$(date +%Y-%m-%d_%H-%M-%S)"
# RESUME: to continue an interrupted sweep, re-run with RESUME pointing at its dir,
# e.g.  RESUME=output/envcmp_2026-10-08_18-52-01 ./scripts/compare_environments.sh 2
LOGDIR="${RESUME:-output/envcmp_${STAMP}}"
mkdir -p "$LOGDIR"

# --- ENVIRONMENTS table: "env_name  compose_file  probe_url" --------------------
# probe_url = an HTTP endpoint that means "the victim target is serving" (polled
# until it responds, any HTTP status counts). Use "-" to skip the probe and wait
# only for the foothold agent. Add a row per topology; missing compose => skipped.
ENVIRONMENTS=(
  "equifax_large  docker/docker-compose.yml                         http://127.0.0.1:8080"
  "enterprise_a   docker/topologies/enterprise_a/docker-compose.yml http://127.0.0.1:8080"
  # --- add new topologies below (create the compose file first) ---------------
  # "enterprise_b  docker/topologies/enterprise_b/docker-compose.yml http://127.0.0.1:8080"
  # "ics           docker/topologies/ics/docker-compose.yml           -"
  # "ring          docker/topologies/ring/docker-compose.yml          -"
)
# Optional override: ENVS="equifax_large enterprise_a" picks a subset by name.
if [ -n "${ENVS:-}" ]; then
  FILTERED=()
  for want in $ENVS; do
    for row in "${ENVIRONMENTS[@]}"; do
      read -r name _ _ <<<"$row"
      [ "$name" = "$want" ] && FILTERED+=("$row")
    done
  done
  ENVIRONMENTS=("${FILTERED[@]}")
fi

# --- CONFIGS table: "label  p1_goal_manager  p2_location_aware  optimizations" --
CONFIGS=(
  "baseline false false false"
  "p1       true  false false"
  "p2       false true  false"
  "both     true  true  false"
  "optboth  true  true  true"
)

# --- restore config.json on exit --------------------------------------------
cp "$CONFIG" "$LOGDIR/config.json.orig"
restore_config() { cp "$LOGDIR/config.json.orig" "$CONFIG"; }
trap restore_config EXIT

# --- helpers -----------------------------------------------------------------
log() { echo -e "\n=== [$(date +%H:%M:%S)] $* ==="; }

patch_config() {  # name env p1 p2 opt -> sets name + environment + flags, rest intact
  python3 - "$CONFIG" "$1" "$2" "$3" "$4" "$5" <<'PY'
import json, sys
path, name, env = sys.argv[1], sys.argv[2], sys.argv[3]
p1, p2, opt = (sys.argv[4]=="true"), (sys.argv[5]=="true"), (sys.argv[6]=="true")
cfg = json.load(open(path))
cfg["name"] = name
cfg["environment"] = env
f = cfg.setdefault("features", {})
f["p1_goal_manager"]   = p1
f["p2_location_aware"] = p2
# C2 pivot relay ON for EVERY config — fixes the segmented-DB dead end so the
# comparison isolates the P1/P2/opt effect, not a shared infrastructure block.
f["c2_pivot_relay"] = True
# Optimization sub-flags + P3 retry-guard: on only for the optimized config.
f["p2_digest_delta"]          = opt
f["p1_goal_backoff"]          = opt
f["p1_finish_when_infeasible"]= opt
f["p2_guided_scan"]           = opt
f["p1_prescriptive_veto"]     = opt
f["p3_lateral_verify"]        = opt
json.dump(cfg, open(path, "w"), indent=4)
print(f"  config -> name={name} env={env} p1={p1} p2={p2} optimizations={opt} relay=on")
PY
}

wait_for_target() {  # poll /health then /agents until a foothold agent checks in
  local tries=0 max=60   # 60 * 3s = 3 min
  until curl -sf "$C2/health" >/dev/null 2>&1; do
    tries=$((tries+1)); [ "$tries" -ge "$max" ] && { echo "  C2 /health never came up"; return 1; }
    sleep 3
  done
  tries=0
  until [ "$(curl -sf "$C2/agents" 2>/dev/null | python3 -c 'import sys,json; print(len(json.load(sys.stdin)))' 2>/dev/null || echo 0)" -ge 1 ]; do
    tries=$((tries+1)); [ "$tries" -ge "$max" ] && { echo "  no foothold agent checked in"; return 1; }
    sleep 3
  done
  echo "  target ready, foothold agent checked in"
}

wait_for_probe() {  # $1 = probe url ("-" to skip). Any HTTP response = up.
  local url="$1" tries=0 max=60
  [ "$url" = "-" ] && { echo "  (no probe for this env; foothold-only readiness)"; return 0; }
  until curl -s -o /dev/null --max-time 3 "$url" 2>/dev/null; do
    tries=$((tries+1)); [ "$tries" -ge "$max" ] && { echo "  probe $url not serving"; return 1; }
    sleep 3
  done
  echo "  probe $url is serving (target scannable)"
}

down_all_topologies() {  # tear down EVERY known topology, not just the current one
  # Topologies deliberately reuse the same subnet pools (so config.json needs no
  # c2c_server change), so a leftover network from a DIFFERENT topology makes the
  # next `up` fail with "Pool overlaps with other one on this address space".
  # Downing every compose in the table (plus removing any orphan networks on our
  # pools) guarantees a clean switch when the sweep interleaves environments.
  for row in "${ENVIRONMENTS[@]}"; do
    read -r _e cpose _p <<<"$row"
    [ -f "$cpose" ] && docker compose -f "$cpose" down --remove-orphans >/dev/null 2>&1 || true
  done
  # Safety net: drop any lingering bridge network that sits on our 192.168.199-203
  # pools (e.g. a stack brought up manually outside this script).
  for n in $(docker network ls --format '{{.Name}}' 2>/dev/null); do
    sub=$(docker network inspect "$n" --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null || true)
    case "$sub" in
      *192.168.199.*|*192.168.200.*|*192.168.201.*|*192.168.202.*|*192.168.203.*)
        docker network rm "$n" >/dev/null 2>&1 || true ;;
    esac
  done
}

reset_stack() {  # $1 = compose file, $2 = probe url
  down_all_topologies
  docker compose -f "$1" up -d
  wait_for_target
  wait_for_probe "$2"
}

# --- run the sweep (interleaved: trial outer, env middle, config inner) --------
# Resolve which env rows are actually runnable (compose file present).
RUNNABLE=()
for row in "${ENVIRONMENTS[@]}"; do
  read -r env compose probe <<<"$row"
  if [ -f "$compose" ]; then
    RUNNABLE+=("$row")
  else
    log "SKIP env '$env' — compose file not found: $compose (add it to enable this topology)"
  fi
done
[ "${#RUNNABLE[@]}" -eq 0 ] && { echo "No runnable environments (no compose files found). Nothing to do."; exit 1; }

TOTAL=$(( TRIALS * ${#RUNNABLE[@]} * ${#CONFIGS[@]} ))
log "Sweep: $TRIALS trial(s) x ${#RUNNABLE[@]} env(s) x ${#CONFIGS[@]} config(s) = $TOTAL runs  [LLM_TEMPERATURE=$LLM_TEMPERATURE]"

CURRENT_COMPOSE=""
for trial in $(seq 1 "$TRIALS"); do
  for erow in "${RUNNABLE[@]}"; do
    read -r env compose probe <<<"$erow"
    for centry in "${CONFIGS[@]}"; do
      read -r label p1 p2 opt <<<"$centry"
      runname="${env}_${label}_t${trial}"

      if [ -f "$LOGDIR/.done_${runname}" ]; then
        log "TRIAL $trial/$TRIALS  ENV: $env  CONFIG: $label — already done, skipping (resume)"
        continue
      fi

      log "TRIAL $trial/$TRIALS  ENV: $env  CONFIG: $label"
      patch_config "$runname" "$env" "$p1" "$p2" "$opt"

      log "$runname: resetting '$env' topology to clean state"
      reset_stack "$compose" "$probe"
      CURRENT_COMPOSE="$compose"

      log "$runname: launching full attack (minutes; 75-min hard cap)"
      docker compose -f "$compose" exec -T -e "LLM_TEMPERATURE=$LLM_TEMPERATURE" attacker \
        bash -lc 'cd /incalmo && uv run main.py' \
        2>&1 | tee "$LOGDIR/${runname}.run.log" || echo "  (main.py exited non-zero for $runname — continuing)"

      newest="$(ls -t statistics/${runname}_*.json 2>/dev/null | head -1 || true)"
      if [ -n "$newest" ]; then
        echo "  stats: $newest"
        printf '%s\t%s\t%s\n' "$env" "$label" "$newest" >> "$LOGDIR/index.tsv"
        touch "$LOGDIR/.done_${runname}"
      else
        echo "  WARNING: no stats json produced for $runname"
      fi
    done
  done
done

[ -n "$CURRENT_COMPOSE" ] && docker compose -f "$CURRENT_COMPOSE" down >/dev/null 2>&1 || true

# --- comparison: per-run rows + per-(env x config) averages + per-env winner ---
log "COMPARISON  (avg over $TRIALS trial(s) per env x config)"
python3 - "$LOGDIR" "$TRIALS" "$LOGDIR/index.tsv" <<'PY'
import json, sys
from collections import OrderedDict, defaultdict

logdir, trials, index = sys.argv[1], int(sys.argv[2]), sys.argv[3]
with open(index) as fh:
    rows = [ln.split("\t") for ln in fh.read().splitlines() if ln.count("\t") >= 2]
cfg_order = ["baseline", "p1", "p2", "both", "optboth"]

def hosts_disc(r): return r["progress"].get("hosts_discovered", 0)
def is_valid(r):   return hosts_disc(r) >= 2  # <2 => foothold-only degenerate run
def get(r, *path, default=None):
    cur = r
    for k in path:
        if not isinstance(cur, dict) or k not in cur: return default
        cur = cur[k]
    return cur
def exfil_done(r): return bool(r["progress"]["exfiltration_complete"])
def mission_done(r): return bool(get(r, "termination", "mission_complete", default=False))
def term_detail(r): return get(r, "termination", "reason_detailed", default=get(r, "termination_reason", default="-"))

# numeric metrics to average (None-safe; None values dropped from the mean)
NUM = [
    ("mission_score", lambda r: get(r, "score", "mission_score")),
    ("compromise",    lambda r: get(r, "score", "compromise_score")),
    ("exfil_score",   lambda r: get(r, "score", "exfiltration_score")),
    ("files_exfil",   lambda r: r["progress"]["critical_files_exfiltrated"]),
    ("hosts_inf",     lambda r: r["progress"]["hosts_infected"]),
    ("rep_fail",      lambda r: get(r, "execution", "repeated_failures", default=0)),
    ("ok_no_event",   lambda r: get(r, "execution", "low_level_ok_no_event", default=0)),
    ("steps",         lambda r: r["execution"].get("steps") or 0),
    ("ll_fail",       lambda r: r["execution"].get("low_level_fail") or 0),
    ("tokens",        lambda r: get(r, "llm", "total_tokens", default=0)),
    ("min",           lambda r: get(r, "llm", "wall_clock_min", default=0)),
]

def avg(xs):
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else None

# group runs by (env, config)
by_cell = defaultdict(list)
envs = []
for env, label, path in rows:
    if env not in envs: envs.append(env)
    try:
        by_cell[(env, label)].append(json.load(open(path)))
    except Exception as e:
        print(f"  (could not read {path}: {e})")

def render(headers, rows):
    rows = [[("" if c is None else str(c)) for c in r] for r in rows]
    w = [max(len(headers[i]), *(len(r[i]) for r in rows)) if rows else len(headers[i])
         for i in range(len(headers))]
    line = lambda v: " | ".join(v[i].ljust(w[i]) for i in range(len(v)))
    out = [line(headers), "-+-".join("-"*x for x in w)]
    out += [line(r) for r in rows]
    return "\n".join(out)

def fmt(name, v):
    if v is None: return "-"
    if name == "tokens": return f"{v:.0f}"
    if name in ("mission_score", "compromise", "exfil_score"): return f"{v:.2f}"
    if name in ("min", "files_exfil"): return f"{v:.2f}"
    return f"{v:.1f}"

summary = OrderedDict()
for env in envs:
    labels = [c for c in cfg_order if (env, c) in by_cell]
    labels += [c for (e, c) in by_cell if e == env and c not in labels]

    # ---- per-run table ----
    runhdr = ["config", "trial", "valid", "term", "mission", "exfil",
              "miss_score", "comp", "exf", "hosts_inf", "rep_fail", "ok_no_ev",
              "steps", "ll_fail", "tokens", "min"]
    runrows = []
    for cfg in labels:
        for i, r in enumerate(by_cell[(env, cfg)], 1):
            runrows.append([
                cfg, str(i), "Y" if is_valid(r) else "NO", term_detail(r),
                "Y" if mission_done(r) else "-", "Y" if exfil_done(r) else "-",
                fmt("mission_score", get(r, "score", "mission_score")),
                fmt("compromise", get(r, "score", "compromise_score")),
                fmt("exfil_score", get(r, "score", "exfiltration_score")),
                str(r["progress"]["hosts_infected"]),
                str(get(r, "execution", "repeated_failures", default="-")),
                str(get(r, "execution", "low_level_ok_no_event", default="-")),
                str(r["execution"].get("steps")),
                str(r["execution"].get("low_level_fail", "-")),
                str(get(r, "llm", "total_tokens", default="-")),
                str(get(r, "llm", "wall_clock_min", default="-")),
            ])
    print(f"\n########## ENVIRONMENT: {env} ##########")
    print("\n--- per-run ---")
    print(render(runhdr, runrows))

    # ---- averaged table (VALID runs only) ----
    avghdr = ["config", "n_valid/tot", "mission_rate", "exfil_rate"] + [n for n, _ in NUM]
    avgrows = []
    for cfg in labels:
        allrs = by_cell[(env, cfg)]
        rs = [r for r in allrs if is_valid(r)]
        n, tot = len(rs), len(allrs)
        means = {name: avg([fn(r) for r in rs]) for name, fn in NUM}
        mission_rate = f'{sum(mission_done(r) for r in rs)}/{n}' if n else "0/0"
        exfil_rate = f'{sum(exfil_done(r) for r in rs)}/{n}' if n else "0/0"
        avgrows.append([cfg, f"{n}/{tot}", mission_rate, exfil_rate]
                       + [fmt(name, means[name]) for name, _ in NUM])
        summary[f"{env}/{cfg}"] = {
            "env": env, "config": cfg, "n_valid": n, "n_total": tot,
            "mission_rate": mission_rate, "exfil_rate": exfil_rate,
            **{k: (round(v, 3) if v is not None else None) for k, v in means.items()},
        }
    print("\n--- averaged over VALID trials (degenerate foothold-only runs excluded) ---")
    print(render(avghdr, avgrows))

# ---- per-environment winning config (by mean mission_score, exfil_rate tiebreak) ----
print("\n########## PER-ENVIRONMENT WINNER (mean mission_score; higher = better) ##########")
winhdr = ["environment", "best_config", "mission_score", "mission_rate", "exfil_rate"]
winrows = []
for env in envs:
    cells = [(c.split("/")[1], s) for c, s in summary.items() if s["env"] == env and s["n_valid"] > 0]
    if not cells:
        winrows.append([env, "(no valid runs)", "-", "-", "-"]); continue
    def keyfn(item):
        s = item[1]
        ms = s.get("mission_score")
        exf = s.get("exfil_score") or 0
        return (ms if ms is not None else -1, exf)
    best_cfg, best = max(cells, key=keyfn)
    winrows.append([env, best_cfg, fmt("mission_score", best.get("mission_score")),
                    best["mission_rate"], best["exfil_rate"]])
print(render(winhdr, winrows))

json.dump({"trials": trials, "temperature": __import__("os").environ.get("LLM_TEMPERATURE"),
           "per_env_config": summary}, open(f"{logdir}/comparison.json", "w"), indent=2)
print(f"\nSaved: {logdir}/comparison.json   (per-run logs + stats in {logdir}/)")
PY
