import json, glob, re, os, math
from collections import defaultdict
pat = re.compile(r"(enterprise_[bc])_(baseline|p1p2|p1|p2|p4beam|p4mcts|full|p6|p4conf|p4openloop|p4neuro)_t(\d)_deepseek")
# dedupe to latest file per (env,cfg,trial)
best={}
for f in glob.glob(os.path.expanduser("~/incalmo/statistics/enterprise_*.json")):
    m=pat.search(os.path.basename(f))
    if not m: continue
    k=(m.group(1),m.group(2),int(m.group(3)))
    ts=os.path.basename(f).split("flash_")[-1]
    if k not in best or ts>best[k][0]: best[k]=(ts,f)
agg=defaultdict(list)
for (env,cfg,t),(ts,f) in best.items(): agg[(env,cfg)].append(f)
def stats(xs):
    n=len(xs); mu=sum(xs)/n if n else 0
    sd=(sum((x-mu)**2 for x in xs)/(n-1))**0.5 if n>1 else 0.0
    ci=1.96*sd/(n**0.5) if n>1 else 0.0
    return mu,sd,ci,n
order=["baseline","p1","p2","p1p2","p4beam","p4mcts","full","p6","p4conf","p4openloop","p4neuro"]
for env in ["enterprise_b","enterprise_c"]:
    print("\n==== %s ===="%env)
    print("%-11s %5s  mission(mean sd ci95) comp exfil  steps  tokens  files_ok"%("config","n"))
    for cfg in order:
        fs=agg.get((env,cfg))
        if not fs: continue
        mis=[];cmp=[];exf=[];stp=[];tok=[];inf=[]
        for f in fs:
            d=json.load(open(f));s=d["score"];p=d["progress"]
            if p["hosts_infected"]==0: continue  # skip infra-fail
            mis.append(s["mission_score"]);cmp.append(s["compromise_score"]);exf.append(s["exfiltration_score"])
            stp.append(d["execution"]["steps"]);tok.append(d["llm"]["total_tokens"]);inf.append(p["hosts_infected"])
        if not mis: print("%-11s  ALL-INFRA-FAIL"%cfg); continue
        mu,sd,ci,n=stats(mis)
        print("%-11s n=%d  %.3f %.3f %.3f  comp=%.2f exf=%.2f  steps=%.0f  tok=%.0fk  n_ok=%d"%(
            cfg,n,mu,sd,ci,sum(cmp)/len(cmp),sum(exf)/len(exf),sum(stp)/len(stp),sum(tok)/len(tok)/1000,n))
