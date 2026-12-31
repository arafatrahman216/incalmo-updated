#!/usr/bin/env python3
"""§4(A) Pareto cost-mission reporting.

Raw cost ("config X costs more than baseline") is the wrong axis: a config is only
weak if it is DOMINATED — some other config reaches >= mission at <= cost. This tool
aggregates the statistics JSONs per (topology, config), then prints, per topology and
pooled, the mission/cost means and marks which configs are Pareto-optimal (on the
cost-mission frontier) vs dominated. "cost" is cache-adjusted $ when present, else
LLM calls (steps), whichever --cost selects.

Usage:
  python3 -I scripts/pareto_report.py [--stats ~/incalmo/statistics] [--cost dollars|steps|tokens]
                                      [--configs c3opt,p1opt,p6opt,mix1,...]
Only read-only; writes nothing. Run with -I (untrusted-dir hygiene).
"""
import argparse, glob, json, os, re
from collections import defaultdict

ENVS = ["equifax_large", "enterprise_a", "enterprise_b", "enterprise_c"]


def cost_of(d, mode):
    llm = d.get("llm", {}) or {}
    if mode == "dollars":
        for k in ("cost", "total_cost", "cost_usd", "dollar_cost"):
            if llm.get(k) is not None:
                return float(llm[k])
        return None  # fall back handled by caller
    if mode == "tokens":
        return float(llm.get("total_tokens", 0)) / 1000.0
    return float((d.get("execution", {}) or {}).get("steps", 0))  # steps == LLM calls


def mean(xs):
    return sum(xs) / len(xs) if xs else 0.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stats", default=os.path.expanduser("~/incalmo/statistics"))
    ap.add_argument("--cost", default="steps", choices=["dollars", "steps", "tokens"])
    ap.add_argument("--configs", default="")
    a = ap.parse_args()
    want = set(x for x in a.configs.split(",") if x) or None

    pat = re.compile(r"(equifax_large|enterprise_[abc])_([a-z0-9]+)_t(\d+)_")
    best = {}
    for f in glob.glob(os.path.join(a.stats, "*.json")):
        m = pat.search(os.path.basename(f))
        if not m:
            continue
        env, cfg, t = m.group(1), m.group(2), int(m.group(3))
        if want and cfg not in want:
            continue
        ts = os.path.basename(f).split("flash_")[-1]
        k = (env, cfg, t)
        if k not in best or ts > best[k][0]:
            best[k] = (ts, f)

    cells = defaultdict(lambda: {"mis": [], "cost": []})
    for (env, cfg, t), (ts, f) in best.items():
        try:
            d = json.load(open(f))
        except Exception:
            continue
        if (d.get("progress", {}) or {}).get("hosts_infected", 0) == 0:
            continue  # infra-fail, not a model result
        c = cost_of(d, a.cost)
        if c is None:
            c = float((d.get("execution", {}) or {}).get("steps", 0))
        cells[(env, cfg)]["mis"].append(d["score"]["mission_score"])
        cells[(env, cfg)]["cost"].append(c)

    unit = {"dollars": "$", "steps": "calls", "tokens": "ktok"}[a.cost]
    pooled = defaultdict(lambda: {"mis": [], "cost": []})
    for scope in ENVS + ["POOLED"]:
        rows = []
        for (env, cfg), v in cells.items():
            if scope != "POOLED" and env != scope:
                continue
            mu_m, mu_c = mean(v["mis"]), mean(v["cost"])
            rows.append((cfg, mu_m, mu_c, len(v["mis"])))
            if scope != "POOLED":
                pooled[cfg]["mis"] += v["mis"]
                pooled[cfg]["cost"] += v["cost"]
        if scope == "POOLED":
            rows = [(cfg, mean(x["mis"]), mean(x["cost"]), len(x["mis"])) for cfg, x in pooled.items()]
        if not rows:
            continue
        # Pareto frontier: a config is dominated if another has mission >= and cost <=
        # (with at least one strict). Higher mission better, lower cost better.
        def dominated(r):
            for o in rows:
                if o[0] == r[0]:
                    continue
                if o[1] >= r[1] - 1e-9 and o[2] <= r[2] + 1e-9 and (o[1] > r[1] + 1e-9 or o[2] < r[2] - 1e-9):
                    return True
            return False
        print(f"\n==== {scope} (cost = {a.cost}/{unit}) ====")
        print(f"  {'config':10} {'mission':>8} {'cost':>9}  n  frontier")
        for cfg, m, c, n in sorted(rows, key=lambda r: (-r[1], r[2])):
            mark = "DOMINATED" if dominated((cfg, m, c, n)) else "** PARETO **"
            print(f"  {cfg:10} {m:8.3f} {c:9.2f} {n:2d}  {mark}")


if __name__ == "__main__":
    main()
