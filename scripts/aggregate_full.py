#!/usr/bin/env python3
"""Full-dispersion aggregator: per-(env,config) mean, std, 95%CI, min, max, n for
mission + $cost + calls + steps, from statistics/ + matching output/ token logs.
Usage: python3 scripts/aggregate_full.py [STATS_DIR]"""
import glob,json,math,os,sys,statistics
CFG=["baseline","p1","p2","p1p2","p4beam","p4mcts","full","p4conf","p4openloop","p4neuro","p6"]
ENVS=["equifax_large","enterprise_a"]
SD=sys.argv[1] if len(sys.argv)>1 else "statistics"
def cost_of(op):
    f=op+"/token_usage.json"
    try: rows=[json.loads(l) for l in open(f) if l.strip()]
    except: return None
    return sum(r.get("cost") or 0 for r in rows) if rows else None
def stats(x):
    if not x: return None
    n=len(x); mean=statistics.mean(x); sd=statistics.stdev(x) if n>1 else 0.0
    ci=1.96*sd/math.sqrt(n) if n>1 else 0.0
    return dict(n=n,mean=mean,sd=sd,ci=ci,lo=min(x),hi=max(x))
for env in ENVS:
    print("\n================ %s ================" % env)
    print("%-11s %3s | %-26s | %-9s | %-22s | %-18s" % ("config","n","mission (mean±CI [min,max] sd)","complete%","$cost (mean [min,max])","calls(mean,sd)"))
    for cfg in CFG:
        M=[];C=[];K=[];MC=[]
        for sf in glob.glob("%s/%s_%s_t*_deepseek-v4-flash*.json" % (SD,env,cfg)):
            try: d=json.load(open(sf))
            except: continue
            v=d["score"]["mission_score"]
            if v is None: continue
            M.append(v); K.append(d["llm"]["calls"]); MC.append(1 if d["termination"]["reason_detailed"]=="mission_complete" else 0)
            op=sf.replace(SD+"/","output/").replace(".json","")
            if os.path.isdir(op):
                c=cost_of(op)
                if c is not None: C.append(c)
        if not M: continue
        m=stats(M); c=stats(C); k=stats(K)
        mc=100*statistics.mean(MC)
        cs=("%.4f [%.4f,%.4f]"%(c["mean"],c["lo"],c["hi"])) if c else "--"
        print("%-11s %3d | %.3f±%.3f [%.2f,%.2f] sd=%.3f | %6.0f%% | %-22s | %.0f sd=%.0f"
              % (cfg,m["n"],m["mean"],m["ci"],m["lo"],m["hi"],m["sd"],mc,cs,k["mean"],k["sd"]))
