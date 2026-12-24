#!/usr/bin/env python3
# Mine ALL run statistics for metric categories beyond mission score.
# Dedup to latest ts per (env,config,trial); exclude infra fails (0 hosts or 0 steps).
import json, glob, collections, statistics, os
ENVS = ["equifax_large","enterprise_a","enterprise_b","enterprise_c"]
CFGS = ["baseline","p1","p2","p1p2","p4beam","p4mcts","full","p4conf","p4openloop","p4neuro","p6","c1p6"]

def num(x,d=0.0):
    try: return float(x)
    except: return d

runs = {}   # (env,label,trial) -> (ts, record)
for fp in glob.glob("statistics/*.json"):
    try: d = json.load(open(fp))
    except: continue
    cfg = d.get("config",{}); env = cfg.get("environment")
    name = cfg.get("name","")
    ts = d.get("timestamp","")
    if env not in ENVS or "_t" not in name: continue
    rest = name[len(env)+1:] if name.startswith(env+"_") else name
    try: label, tr = rest.rsplit("_t",1); trial=int(tr)
    except: continue
    if label not in CFGS: continue
    k=(env,label,trial)
    if k not in runs or ts > runs[k][0]: runs[k]=(ts,d)

def derive(d):
    sc=d.get("score",{}); pr=d.get("progress",{}); ex=d.get("execution",{}); lm=d.get("llm",{}); tm=d.get("termination",{})
    steps=num(ex.get("steps"));
    llok=num(ex.get("low_level_ok")); llfail=num(ex.get("low_level_fail")); llne=num(ex.get("low_level_ok_no_event"))
    atot=num(ex.get("actions_total")); rep=num(ex.get("repeated_actions"))
    cf=num(pr.get("credentials_found")); cu=num(pr.get("credentials_utilized"))
    fd=num(pr.get("critical_files_discovered")); fx=num(pr.get("critical_files_exfiltrated"))
    gh=num(sc.get("total_goal_hosts"),1); hi=num(pr.get("hosts_infected"))
    reason = tm.get("reason_detailed") or d.get("termination_reason","?")
    return dict(
        mission=num(sc.get("mission_score")), comp=num(sc.get("compromise_score")), exfil=num(sc.get("exfiltration_score")),
        steps=steps, calls=num(lm.get("calls")), wall=num(lm.get("wall_clock_min")),
        out_tok=num(lm.get("output_tokens")), tot_tok=num(lm.get("total_tokens")),
        act_success = llok/(llok+llfail) if (llok+llfail)>0 else float('nan'),
        no_event = llne/llok if llok>0 else float('nan'),
        waste = rep/atot if atot>0 else float('nan'),
        rep_fail = num(ex.get("repeated_failures")),
        cred_util = cu/cf if cf>0 else float('nan'),
        exfil_conv = fx/fd if fd>0 else float('nan'),
        hosts_root = num(pr.get("hosts_root")),
        host_cov = hi/gh if gh>0 else float('nan'),
        subnets = len(pr.get("subnets_discovered",[])),
        steps_per_mission = steps/max(num(sc.get("mission_score")),1e-9),
        reason=reason, mission_complete = 1.0 if tm.get("mission_complete") else 0.0,
    )

# per (env,label) list of per-run derived
by = collections.defaultdict(list)
infra=0
for (env,label,trial),(ts,d) in runs.items():
    r=derive(d)
    if r["steps"]==0 or (d.get("progress",{}).get("hosts_infected",0)==0):
        infra+=1; continue
    by[(env,label)].append(r)

def mean(xs):
    xs=[x for x in xs if x==x]  # drop nan
    return statistics.mean(xs) if xs else float('nan')

# aggregate per label across 4 envs (mean of per-env means)
METRICS=["mission","act_success","no_event","waste","rep_fail","cred_util","exfil_conv","hosts_root","wall","out_tok","steps","calls"]
print("=== PER-CONFIG, averaged across the 4 topologies (infra fails excluded; n per env in brackets) ===")
hdr = f"{'config':10s}"+"".join(f"{m[:8]:>9}" for m in METRICS)+"   envs(n)"
print(hdr)
rows={}
for label in CFGS:
    envvals={m:[] for m in METRICS}; ns=[]
    present=False
    for env in ENVS:
        rs=by.get((env,label),[])
        if not rs: ns.append(f"{env[:3]}0"); continue
        present=True; ns.append(f"{env.split('_')[-1][:3] if env!='equifax_large' else 'eq'}{len(rs)}")
        for m in METRICS: envvals[m].append(mean([r[m] for r in rs]))
    if not present: continue
    agg={m:mean(envvals[m]) for m in METRICS}
    rows[label]=agg
    def fmt(m):
        v=agg[m]
        if v!=v: return f"{'--':>9}"
        if m in ("out_tok",): return f"{v/1000:8.0f}k"
        if m in ("wall","steps","calls","rep_fail","hosts_root"): return f"{v:9.1f}"
        return f"{v:9.3f}"
    print(f"{label:10s}"+"".join(fmt(m) for m in METRICS)+"   "+",".join(ns))

# failure-mode mix per label (pooled across envs)
print("\n=== TERMINATION / FAILURE-MODE MIX per config (pooled across 4 topos, % of runs) ===")
print(f"{'config':10s}{'finished%':>11}{'timeout%':>10}{'maxstep%':>10}{'safety%':>9}{'n':>5}")
for label in CFGS:
    allr=[r for env in ENVS for r in by.get((env,label),[])]
    if not allr: continue
    n=len(allr)
    def pct(key):
        if key=="finished": c=sum(1 for r in allr if r["mission_complete"]>0.5)
        elif key=="timeout": c=sum(1 for r in allr if "timeout" in str(r["reason"]).lower())
        elif key=="maxstep": c=sum(1 for r in allr if "max" in str(r["reason"]).lower() or "step" in str(r["reason"]).lower())
        elif key=="safety": c=sum(1 for r in allr if "safety" in str(r["reason"]).lower() or "valve" in str(r["reason"]).lower())
        return 100*c/n
    print(f"{label:10s}{pct('finished'):11.0f}{pct('timeout'):10.0f}{pct('maxstep'):10.0f}{pct('safety'):9.0f}{n:5d}")
print(f"\n(excluded {infra} infra-fail runs: 0 hosts or 0 steps)")
