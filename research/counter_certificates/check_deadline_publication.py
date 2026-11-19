"""Verify the joint deadline bound by enumeration and by replay of signed CT leaf timestamps."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_ct_certified_service import policy
from ct_balance_log import route
from ct_public_prefix import LOGS, verify
from deadline_publication import Publisher, online_cuts, optimal, predecessor_floors
from trace_publication import PatriciaEvents, perfect, price


def small():
    rng = Random(29743)
    traces = calendars = 0
    for n in range(1, 12):
        for _ in range(30):
            slots, due, events = [], [], []
            for i in range(n):
                s = (slots[-1] if slots else 0) + rng.randrange(4)
                slots.append(s)
                due.append(s + rng.randrange(7))
                events.append([rng.randrange(6) for _ in range(rng.randrange(5))])
            weights = [rng.randrange(15) for _ in range(6)]
            costs = dict(start=rng.choice((0, 1, 63, (1 << 31) + 17, (1 << 60) - 9)),
                         per_cut=rng.randrange(6), raw=rng.randrange(9))
            bounds = tuple(predecessor_floors(slots, due))
            for i, f in enumerate(bounds, 1):
                assert all((j >= f) == (slots[i-1] <= min(due[j:i])) for j in range(i))
            best = None
            for mask in range(1 << (n-1)):
                cuts = [i+1 for i in range(n-1) if mask & (1 << i)] + [n]
                if all(a >= bounds[b-1] for a,b in zip([0]+cuts, cuts)):
                    candidate = price(events, weights, cuts, **costs),len(cuts)
                    if best is None or candidate < best:
                        best = candidate
                calendars += 1
            oracle = optimal(events, weights, slots, due, **costs)
            assert (oracle.price,len(oracle.cuts)) == best
            greedy = tuple(online_cuts(zip(slots, due)))
            assert all(slots[t-1] <= wall <= min(due[a:t]) for (a,_), (t,wall) in zip(((0,-1),)+greedy,greedy))
            assert all(x[1] < y[1] for x,y in zip(greedy,greedy[1:]))
            assert price(events, weights, [t for t,_ in greedy], **costs) <= 2*oracle.price
            engine = Publisher()
            issued = []
            for now in range(max(due)+1):
                for a,d in zip(slots,due):
                    if a == now:
                        assert engine.add(a,d) is None
                cut=engine.through(now)
                if cut is not None:
                    issued.append(cut)
            assert tuple(issued)==greedy
            traces += 1
    assert optimal([], [], [], []).price == 0
    print(dict(traces=traces, calendars=calendars))


def signed_clock(a):
    data = a.corpus.read_bytes()
    corpus = json.loads(data)
    verify(corpus, LOGS[a.ct_log])
    raw = [b64decode(r,validate=True) for r in corpus["Texts"]]
    assert 0 <= a.start < len(raw) and all(len(r)>=12 and r[:2]==bytes(2) for r in raw)
    stamps = [int.from_bytes(r[2:10],"big") for r in raw]
    mapper = sha256(a.wasm.read_bytes()).digest()
    keys = []
    with policy(a.reader,a.wasm,mapper) as project:
        for i in range(0,len(raw),256):
            keys.extend(tuple(route(k) for k in set(row)) for row in project(raw[i:i+256]))
    index = PatriciaEvents(keys)
    events = [index.at(i,keys[i]) for i in range(a.start,len(keys))]
    weights = [1]*len(index.parent)
    observed = stamps[a.start:]
    prefix_max = max(stamps[:a.start], default=0)
    ready = []
    for t in observed:
        prefix_max=max(prefix_max,t)
        ready.append(prefix_max)
    cases=[]
    for grid, allowance in ((60000,300000),(60000,3600000),(300000,86400000)):
        releases=[(t+grid-1)//grid for t in ready]
        deadlines=[(t+allowance)//grid for t in observed]
        issued=tuple(online_cuts(zip(releases,deadlines)))
        cuts=[t for t,_ in issued]
        first_last_slots=(releases[0],max(deadlines))
        for fee in (0,64):
            costs=dict(start=a.start,per_cut=fee,raw=1)
            best=optimal(events,weights,releases,deadlines,**costs)
            score=price(events,weights,cuts,**costs)
            assert best.price==price(events,weights,best.cuts,**costs) and best.price<=score<=2*best.price
            assert all(releases[t-1]<=min(deadlines[s:t]) for s,t in zip((0,)+best.cuts,best.cuts))
            best_slots=[releases[t-1] for t in best.cuts]
            assert all(i<j for i,j in zip(best_slots,best_slots[1:]))
            cases.append(dict(slot_ms=grid,delay_ms=allowance,per_new_cut=fee,greedy=score,minimum=best.price,
                              greedy_cuts=cuts,optimal_cuts=best.cuts,greedy_signing_slots=[s for _,s in issued],
                              earliest_optimal_slots=best_slots,slot_horizon=first_last_slots))
    info=dict(corpus=sha256(data).hexdigest(),log=a.ct_log,start=a.start,end=len(raw),
              max_timestamp_reordering_ms=max(x-y for x,y in zip(ready,observed)),raw_perfect=perfect(len(raw))-perfect(a.start),
              clock="ordered prefix availability approximated by the maximum raw SCT timestamp; hypothetical signing slots",
              cases=cases)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(info,separators=(",",":"))+"\n")
    print([(r["delay_ms"],r["per_new_cut"],len(r["greedy_cuts"]),len(r["optimal_cuts"]),r["greedy"],r["minimum"]) for r in cases])


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for field in ("corpus","reader","wasm","output"):
        p.add_argument(field,type=Path,nargs="?")
    p.add_argument("--start",type=int,default=0)
    p.add_argument("--ct-log",choices=sorted(LOGS),default="argon")
    args=p.parse_args()
    signed_clock(args) if args.corpus else small()
