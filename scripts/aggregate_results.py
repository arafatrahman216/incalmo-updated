#!/usr/bin/env python3
"""Aggregate the overnight grid's per-run statistics into per-(env,config) tables
with mean +/- 95% CI, for the paper. Dependency-light (stdlib only).

Usage: python3 scripts/aggregate_results.py [STATS_DIR] [--out DIR] [--model MODEL]
"""
import glob, json, math, os, sys
from collections import defaultdict

ENVS = ["equifax_large", "enterprise_a"]
LABELS = ["baseline", "p1", "p2", "p1p2", "p4beam", "p4mcts", "full", "p4conf", "p4openloop", "p4neuro"]
METRICS = ["mission_score", "compromise_score", "exfiltration_score"]
EXEC = ["steps", "low_level_ok_no_event", "repeated_failures"]
_T95 = {1:12.71,2:4.30,3:3.18,4:2.78,5:2.57,6:2.45,7:2.36,8:2.31,9:2.26,10:2.23}

def _ci95(xs):
    n=len(xs)
    if n==0: return (None,None,None)
    m=sum(xs)/n
    if n==1: return (m,0.0,0.0)
    var=sum((x-m)**2 for x in xs)/(n-1); sd=math.sqrt(var)
    t=_T95.get(n-1,2.0); return (m,sd,t*sd/math.sqrt(n))

def main():
    args=[a for a in sys.argv[1:] if not a.startswith("--")]
    stats_dir=args[0] if args else "statistics"
    out_dir="paperwrite/results"; model=None
    for i,a in enumerate(sys.argv):
        if a=="--out" and i+1<len(sys.argv): out_dir=sys.argv[i+1]
        if a=="--model" and i+1<len(sys.argv): model=sys.argv[i+1]
    os.makedirs(out_dir,exist_ok=True)
    cells=defaultdict(list)
    for env in ENVS:
        for label in LABELS:
            for fn in glob.glob(os.path.join(stats_dir,f"{env}_{label}_t*.json")):
                try: d=json.load(open(fn))
                except Exception: continue
                if model and model not in os.path.basename(fn): continue
                s=d.get("score",{}); ex=d.get("execution",{}); llm=d.get("llm",{})
                cells[(env,label)].append({
                    "mission_score":s.get("mission_score"),
                    "compromise_score":s.get("compromise_score"),
                    "exfiltration_score":s.get("exfiltration_score"),
                    "steps":ex.get("steps"),
                    "low_level_ok_no_event":ex.get("low_level_ok_no_event"),
                    "repeated_failures":ex.get("repeated_failures"),
                    "total_tokens":llm.get("total_tokens"),
                    "wall":llm.get("wall_clock_min"),
                    "term":(d.get("termination") or {}).get("reason_detailed"),
                    "file":os.path.basename(fn)})
    summary={}; rows=[]
    for env in ENVS:
        for label in LABELS:
            runs=cells.get((env,label),[])
            if not runs: continue
            cell={"env":env,"config":label,"n":len(runs)}
            for key in METRICS+EXEC+["total_tokens"]:
                xs=[r[key] for r in runs if isinstance(r.get(key),(int,float))]
                m,sd,half=_ci95(xs); cell[key]={"mean":m,"sd":sd,"ci95":half,"n":len(xs)}
            cell["mission_complete_rate"]=sum(1 for r in runs if r.get("term")=="mission_complete")/len(runs)
            cell["files"]=[r["file"] for r in runs]
            summary[f"{env}/{label}"]=cell; rows.append(cell)
    def fmt(c,k):
        v=c.get(k,{})
        if not v or v.get("mean") is None: return "  --  "
        if v.get("n",0)<=1: return f"{v['mean']:.3f}      "
        return f"{v['mean']:.3f}±{v['ci95']:.3f}"
    print(f"\n{'env':14}{'config':9}{'n':>3}  {'mission':>12} {'compromise':>12} {'exfil':>12} {'steps':>10} {'okNoEv':>9} {'tokens':>12}  mc%")
    print("-"*116)
    for c in rows:
        print(f"{c['env']:14}{c['config']:9}{c['n']:>3}  {fmt(c,'mission_score'):>12} {fmt(c,'compromise_score'):>12} {fmt(c,'exfiltration_score'):>12} {fmt(c,'steps'):>10} {fmt(c,'low_level_ok_no_event'):>9} {fmt(c,'total_tokens'):>12}  {c['mission_complete_rate']*100:.0f}%")
    json.dump(summary,open(os.path.join(out_dir,"summary.json"),"w"),indent=2)
    with open(os.path.join(out_dir,"summary.csv"),"w") as f:
        f.write("env,config,n,mission_mean,mission_ci95,compromise_mean,exfil_mean,steps_mean,ok_no_event_mean,tokens_mean,mission_complete_rate\n")
        for c in rows:
            def g(k,s="mean"):
                v=c.get(k,{}); return "" if not v or v.get(s) is None else f"{v[s]:.4f}"
            f.write(f"{c['env']},{c['config']},{c['n']},{g('mission_score')},{g('mission_score','ci95')},{g('compromise_score')},{g('exfiltration_score')},{g('steps')},{g('low_level_ok_no_event')},{g('total_tokens')},{c['mission_complete_rate']:.3f}\n")
    # ---- LaTeX table fragment (booktabs rows) for the paper ----
    def tex_num(c, k, dec=3):
        v = c.get(k, {})
        if not v or v.get("mean") is None:
            return "--"
        if v.get("n", 0) <= 1:
            return f"{v['mean']:.{dec}f}"
        return f"{v['mean']:.{dec}f}$\\pm${v['ci95']:.{dec}f}"
    label_tex = {"baseline":"baseline","p1":"P1","p2":"P2","p1p2":"P1+P2",
                 "p4beam":"P4-beam","p4mcts":"P4-MCTS","full":"full"}
    env_tex = {"equifax_large":"Equifax","enterprise_a":"Enterprise-A"}
    lines = []
    last_env = None
    for c in rows:
        e = env_tex.get(c["env"], c["env"])
        ecol = e if c["env"] != last_env else ""
        last_env = c["env"]
        toks = c.get("total_tokens", {})
        tokstr = "--" if not toks or toks.get("mean") is None else f"{toks['mean']/1000:.0f}k"
        lines.append(
            f"    {ecol} & {label_tex.get(c['config'],c['config'])} (n={c['n']}) & "
            f"{tex_num(c,'mission_score')} & {tex_num(c,'compromise_score')} & "
            f"{tex_num(c,'exfiltration_score')} & {tex_num(c,'steps',1)} & {tokstr} \\\\"
        )
    with open(os.path.join(out_dir, "table.tex"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"wrote {out_dir}/table.tex")
    print(f"\nwrote {out_dir}/summary.json and summary.csv")

if __name__=="__main__": main()
