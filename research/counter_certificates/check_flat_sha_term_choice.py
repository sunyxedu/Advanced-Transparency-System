"""Price full-compression reuse for both sides of a flat/hot source, and check the SHA order hardness reduction."""

import argparse
from itertools import permutations,product
import json
from random import Random

from check_four_slot_workloads import load
from flat_sha_midstate import blocks
from flat_sha_order import best_order
from flat_sha_term_choice import optimal_sets,portfolio
from measure_flat_sha_four import OUT
from wide_flat_source_cache import frames,make_profile,move_to_end,tariffs


def check():
    rnd=Random(418)
    cnt=0
    for n in range(1,9):
        for _ in range(60):
            # Disjoint side-specific literal domains, plus known mandatory inputs.
            left=[{z for z in range(7) if rnd.getrandbits(1)}|{100} for e in range(n)]
            right=[{z for z in range(10,17) if rnd.getrandbits(1)}|{100} for e in range(n)]
            mincost=min(len(set().union(*[(left,right)[c][i] for i,c in enumerate(w)])) for w in product(range(2),repeat=n))
            assert optimal_sets(left,right)["optimum"]==mincost
            cnt+=1
    for n in range(2,7):
        for _ in range(8):
            edges=[(i,j) for j in range(n) for i in range(j) if rnd.getrandbits(1)]
            if not edges:continue
            deg=[sum(k in e for e in edges) for k in range(n)]
            delta=max(deg);live=(1<<(2*n))-1;h=13
            masks=[(3<<(2*i))|(3<<(2*j)) for i,j in edges for t in range(2)]
            masks.extend(3<<(2*i) for i in range(n) for _ in range(delta-deg[i]))
            cuts=[(live,u,h,True) for u in masks]
            _,chosen=best_order(2*n,cuts)
            actual=delta*n*(n-1)//2-(len(masks)*blocks(h+64*n)-chosen)
            ideal=min(sum(abs(p[a]-p[b]) for a,b in edges) for p in permutations(range(n)))
            assert actual==ideal
    return dict(brute_portfolios=cnt,verified_minla=True)


def run(case):
    _,edits,roots,meta=load(case,0 if case=="go" else 32)
    base=frames(edits,roots)
    original=json.loads((OUT/(case+"-wide.json")).read_bytes())
    result={}
    for bits in (2,4,6,8):
        fan=1<<bits;sub=original["method_fanouts"][str(fan)]
        profiles,common=make_profile(base,bits)
        events=tariffs(profiles,bits);view=sub["policies"]["best_split_hot_last"]
        hot=view["hot"];order=move_to_end(fan,hot)
        row=portfolio(base,profiles,events,bits,order,hot)
        assert all(v["all_flat"]<=view["cached_flat_blocks"] for v in row.values())
        scores={k:(v["all_flat"],v["all_alternative"],v["optimum"]) for k,v in row.items()}
        result[fan]=dict(slot=hot,ordinary_below=common,**row)
        if fan<=16:
            best=(None,None,None)
            direct=None
            for candidate in range(fan):
                alternatives=portfolio(base,profiles,events,bits,move_to_end(fan,candidate),candidate,hot_only=True)
                for side,v in alternatives.items():
                    item=v["optimum"],candidate,side
                    if best[0] is None or item<best:
                        best=item
                    if direct is None or v["all_flat"]<direct:
                        direct=v["all_flat"]
            result[fan]["exhaustive_single_hot"]=dict(flat=direct,portfolio=best[0],slot=best[1],direction=best[2])
        print(case,fan,scores,flush=True)
    (OUT/(case+"-portfolio.json")).write_text(json.dumps(result,indent=2)+"\n")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("case",nargs="?",default="test",
        choices=("test","go","sabre","argon"))
    case=p.parse_args().case
    if case=="test":
        r=check();(OUT/"portfolio-checks.json").write_text(json.dumps(r,indent=2)+"\n");print(r)
    else:
        run(case)
