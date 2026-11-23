"""Price matched SHA roots at the actual top 4,16,64,256 original hash-route slots of three signed logs."""

import argparse
from collections import Counter
from hashlib import sha256
from itertools import combinations,permutations
import json
from pathlib import Path
from random import Random

from check_four_slot_workloads import load
from check_named_prefix_patricia import calendar,inputs,trace
from flat_sha_midstate import blocks
from flat_sha_order import best_cuts,best_order,exposure
from measure_flat_sha_four import OUT
from named_prefix_patricia import Layout,_proof,verify
import raw_sha_opening as engine
from wide_flat_source_cache import first_cohort,frames,hot_last_choice,make_profile,move_to_end,simulate,tariffs


def hot_model(events,slot):
    total=0
    for live,u,h,reuse in events:
        if not u:
            continue
        n=live.bit_count();bit=1<<slot
        if not live&bit:
            earliest=u&-u
            k=(live&(earliest-1)).bit_count()
            total+=blocks(h+32*n)-((h+32*k)//64 if reuse else 0)
            continue
        total+=2
        rest=u&~bit
        if not reuse:
            total+=blocks(21+h)+blocks(h+1+32*(n-1))
        elif rest:
            earliest=rest&-rest;k=(live&~bit&(earliest-1)).bit_count()
            total+=blocks(h+1+32*(n-1))-(h+1+32*k)//64
    return total


def audit():
    rng=Random(772)
    permutations_checked=layouts=0
    for m in range(1,8):
        for _ in range(12):
            live=0;events=[]
            for j in range(9):
                mask=rng.randrange(1,1<<m);seen=live|mask
                events.append((seen,mask,42+seen.bit_count()%3,seen==live));live=seen
            order,cost=best_order(m,events)
            all_costs=[exposure(p,events) for p in permutations(range(m))]
            assert cost==min(all_costs)==exposure(order,events)
            hot,p,h=hot_last_choice(m,events)
            assert h==min(exposure(move_to_end(m,i),events) for i in range(m))==exposure(p,events)
            permutations_checked+=len(all_costs)
    for c in range(1,11):
        for k in range(c):
            for _ in range(4):
                rates=[rng.randrange(12) for i in range(c)]
                cuts,saved=best_cuts(rates,k)
                def price(selected):
                    return sum(n*max([0,*[q for q in selected if q<=i]]) for i,n in enumerate(rates))
                assert saved==price(cuts)==max(price(x) for x in combinations(range(1,c),k))
                layouts+=1
    return dict(permutations_checked=permutations_checked,anchor_histograms=layouts)


def run(case):
    n,width={"go":(49152,0),"sabre":(8192,32),"argon":(24576,32)}[case]
    dates,edits,native_roots,meta=load(case,width)
    rows,labels,leaves,sample,trust,_=inputs(case,n)
    _,observed,views,_,_=trace(labels,leaves,sample,trust,calendar(case,n,width))
    assert observed==edits and [v.mapping for v in views]==native_roots
    assert sample.signed_size==meta["signed_size"] and sample.tree.at(n).root.hex()==meta["raw_hash"]
    base=frames(edits,native_roots)
    all_blocks=2*(len(base.nodes)-1)
    result=dict(**meta,epochs=len(dates),ordinary_full_binary_blocks=all_blocks,method_fanouts={})
    for bits in (2,4,6,8):
        fan=1<<bits
        profiles,common=make_profile(base,bits)
        events=tariffs(profiles,bits)
        seed=next((i+1 for i,size in enumerate(dates) if size>=128),len(dates))
        best_hot_order,order,_=hot_last_choice(fan,events)
        evidence=[]
        for e,(cells,changed) in enumerate(profiles,1):
            for name,k,head in edits[e-1][:1]:
                v=cells[k>>(256-bits)];proof=_proof(Layout(0),v,name,base.nodes.__getitem__,lambda i:base.nodes[i].digest)
                assert verify(Layout(0),base.nodes[v].digest,name,proof)==head
                evidence.append(proof)
        public=tuple(range(fan))
        hot=min(range(fan),key=lambda i:hot_model(events,i))
        choices=[("numeric",public,hot),("best_moved_last",order,best_hot_order),
                 ("best_split_hot_last",move_to_end(fan,hot),hot)]
        if fan<=16:
            exact,minimum=best_order(fan,events)
            choices.append(("optimal_joint_fixed_order",exact,exact[-1]))
        tested={}
        for label,ordering,which in choices:
            vals=simulate(base,profiles,events,bits,ordering,hot=which,exercise=label in ("numeric","best_split_hot_last"))
            assert vals["cached_flat_blocks"]<=exposure(ordering,events)
            if ordering==move_to_end(fan,which):
                assert vals["hot_split_cached_blocks"]<=hot_model(events,which)
            vals.update(order=list(ordering),hot=which,structural_flat=exposure(ordering,events),
                        entire_hybrid_cached=common+vals["cached_flat_blocks"])
            tested[label]=vals
        # A causal prefix may choose a fixed hot-last policy once. Fuse its reconfiguration with the
        # first subsequent publication. Charge a full rebuild if the learned rule ID changes.
        causal=[]
        for label,cut in (("early",seed),("half",max(1,len(dates)//2))):
            cslot,corder=first_cohort(profiles,events,bits,cut)
            before=tested["numeric"] if cut==len(events) else simulate(base,profiles[:cut],events[:cut],bits,public,hot=None)
            if corder==public or cut==len(events):
                total=tested["numeric"]["cached_flat_blocks"];changed=False
            else:
                tail=list(events[cut:]);l,u,h,_=tail[0];tail[0]=(l,u,h,False)
                # The new writer starts with the entire current state at first publication in this rule.
                after=list(profiles[cut:]);cells,_=after[0];after[0]=(cells,set(cells))
                later=simulate(base,after,tail,bits,corder,hot=None)
                total=before["cached_flat_blocks"]+later["cached_flat_blocks"];changed=True
            causal.append(dict(training_at=dates[cut-1],label=label,slot=cslot,changed_policy=changed,
                               cached_top_blocks=total,entire=common+total))
        # Stable fully populated dates are the direct apples-to-apples finite cache-budget problem.
        rule=tested["best_moved_last"]
        raw_hist=Counter({(n,j):frequency for n,j,frequency in rule.pop("first_cut_histogram")})
        h=events[-1][2];nfinal=events[-1][0].bit_count()
        hist=[raw_hist[nfinal,j] for j in range(blocks(h+32*nfinal))]
        budget={k:best_cuts(hist,k) for k in (0,1,2,4,8)}
        for row in tested.values():
            row.pop("first_cut_histogram",None)
        result["method_fanouts"][str(fan)]=dict(common_native_below_and_leaves=common,
            native_top_binary_blocks=all_blocks-common,header_bytes=h,policies=tested,causal=causal,
            cuts_at_final_occupancy=dict(events=sum(hist),child_count=nfinal,
                                        full_before_cuts=sum(hist)*len(hist),budgets=budget),
            checked_below_slot_proofs=len(evidence),below_proofs_sha256=sha256(b"".join(evidence)).hexdigest())
        print(case,fan,common,[(j,v["cached_flat_blocks"],v["hot_split_cached_blocks"]) for j,v in tested.items()],flush=True)
        (OUT/(case+"-wide.json")).write_text(json.dumps(result,indent=2)+"\n")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",nargs="?",default="test",choices=("test","go","argon","sabre"))
    name=p.parse_args().case
    OUT.mkdir(exist_ok=True,parents=True)
    if not engine.LIB.exists():engine.build()
    if name=="test":
        r=audit();(OUT/"order-checks.json").write_text(json.dumps(r,indent=2)+"\n");print(r)
    else:
        run(name)
