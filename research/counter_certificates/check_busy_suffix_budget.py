"""Cross-check the preemptible-work ledger and price contiguous suffix episodes on measured guest cycles."""

import argparse
from itertools import product
import json
from pathlib import Path

from checkpoint_overlay import Schedule


def exhaustive():
    tests = 0
    for n in range(1,7):
        for jobs in product((0,1,3,6),repeat=n):
            for budgets in ((2,)*n,tuple((i%3)+1 for i in range(n))):
                trial, queue, anchor, busy = Schedule(), [], 0, []
                for i,(w,b) in enumerate(zip(jobs,budgets,strict=True)):
                    queue.extend([i]*w)
                    del queue[:b]
                    active = trial.tick(w,b)
                    exact = max([0]+[sum(jobs[j:i+1])-sum(budgets[j:i+1]) for j in range(i+1)])
                    assert trial.debt == len(queue) == exact and active == bool(queue)
                    if queue:
                        busy.append(i)
                    else:
                        anchor = i+1
                    assert trial.base == anchor
                assert trial.busy_budget == sum(budgets[i] for i in busy) <= sum(jobs)
                tests += 1
    return tests


def measured(source, main, side):
    data = json.loads(source.read_bytes())
    runs = {name:{r["start"]:r["cycles"] for r in data["cases"] if r["mode"] == name} for name in (main,side)}
    assert runs[main] and runs[main].keys() == runs[side].keys()
    ordered = sorted(runs[main])
    assert ordered == list(range(data["from_raw"],data["to_raw"],data["block"]))
    result = []
    for quantum in (1 << 18,1 << 19,1 << 20):
        trial, both, additional, starts, intervals = Schedule(),0,0,0,[]
        for start in ordered:
            new = trial.tick(runs[main][start],quantum,size=data["block"])
            if new:
                both += 1
                additional += runs[side][start]
                if not starts:
                    intervals.append([start,start+data["block"]])
                else:
                    intervals[-1][1] = start+data["block"]
            starts = int(new)
        result.append(dict(cycle_budget=quantum,primary_total=trial.work,used_primary=trial.spent,
                           debt_at_stop=trial.debt,busy_steps=both,busy_epochs=trial.epochs,
                           longest_suffix_rows=trial.longest_suffix,actual_busy_budget=trial.busy_budget,
                           comparison_at_full_directory=additional,intervals=intervals))
    return result


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("report",nargs="?",type=Path)
    p.add_argument("--output",type=Path)
    p.add_argument("--main",default="bucket-buffered")
    p.add_argument("--side",default="compact-joint")
    a=p.parse_args()
    results=dict(exhaustive_traces=exhaustive())
    if a.report:
        results["measured_primary_assuming_preemption"]=measured(a.report,a.main,a.side)
    if a.output:
        a.output.write_text(json.dumps(results,indent=2)+"\n")
    print(json.dumps({k:v if k=="exhaustive_traces" else [{j:x for j,x in w.items() if j!="intervals"}
                     for w in v] for k,v in results.items()}))
