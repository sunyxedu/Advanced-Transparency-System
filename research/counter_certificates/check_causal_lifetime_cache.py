"""Audit prefix-optimal storage with actual current-root reachability and no expiry predictions in the allocator."""

import argparse
from itertools import combinations_with_replacement, product
import json
from random import Random
from time import process_time

from causal_lifetime_cache import CausalCache
from check_version_page_service import load
from check_vindex_lifetime_cache import AREA, NAMES
import external_prefix_caps as cbor
from lifetime_cache_frontier import minimum_cache, missing_counts
from packed_digit_runs import require
from posting_lifetime_plan import PostingPlan
from raw_rfc_lifetimes import RawPlan
from uniform_retirement_tracks import UniformCache
from vindex_dated_plan import NativePlan
from vindex_joint_lifetime import write_posting_cache
from vindex_lifetime_cache import native_lifetimes, write_cache


def tiny():
    rng=Random(27433)
    checks=0
    for e in range(1,5):
        spans=[(a,b) for a in range(e) for b in range(a,e)]
        for intervals in combinations_with_replacement(spans,3):
            for budgets in product(range(3),repeat=e):
                online=CausalCache()
                tracks=UniformCache(budgets[0]) if len(set(budgets))==1 else None
                for t in range(e):
                    born=[i for i,(a,b) in enumerate(intervals) if a==t]
                    dead=[i for i,(a,b) in enumerate(intervals) if b+1==t]
                    rng.shuffle(dead)
                    rng.shuffle(born)
                    online.publish(budgets[t],born,dead)
                    if tracks is not None:
                        tracks.publish(born,dead)
                    ids=[i for i,(a,b) in enumerate(intervals) if a<=t]
                    truncated=[(intervals[i][0],min(intervals[i][1],t)) for i in ids]
                    best=minimum_cache(truncated,budgets[:t+1])
                    bank=online.exact_bank()
                    counts=missing_counts(truncated,[i in bank for i in ids],t+1)
                    require(len(bank)==online.minimum_words()==sum(best) and all(a<=b for a,b in zip(counts,budgets))
                            and online.live_omissions<=budgets[t],"causal cache disagrees with prefix optimum")
                    if tracks is not None:
                        chosen=tracks.exact_bank()
                        require(len(chosen)==tracks.minimum_words()==len(bank) and
                                all(n<=budgets[t] for n in missing_counts(truncated,[v in chosen for v in ids],t+1)),
                                "track policy missed the integral prefix frontier")
                    checks+=1
    print(checks,"prefix optima with varying capacities and shuffled retirement order")


class Reachable:
    def __init__(self,children):
        self.children=children
        self.refs={}
        self.roots=()
        self.edges=0

    def update(self,new):
        born=[]
        retired=[]
        stack=list(new)
        while stack:
            v=stack.pop()
            self.edges+=1
            count=self.refs.get(v,0)
            self.refs[v]=count+1
            if count==0:
                born.append(v)
                stack.extend(self.children(v))
        stack=list(self.roots)
        while stack:
            v=stack.pop()
            self.edges+=1
            count=self.refs[v]
            if count==1:
                del self.refs[v]
                retired.append(v)
                stack.extend(self.children(v))
            else:
                self.refs[v]=count-1
        self.roots=tuple(new)
        return born,retired


def run(case):
    path=AREA/case
    dest=path/"whole"
    folder=path/"joint"
    src,dates,raw_rows,_,_,_,_=load(case)
    m=NativePlan(src)
    pins,map_rows,map_periods=native_lifetimes(m)
    p=PostingPlan(m)
    r=RawPlan(raw_rows,dates)
    mo=len(p.hashes)
    ro=mo+len(m.hashes)
    def children(v):
        if v<mo:return p.children[v]
        if v>=ro:return tuple(ro+c for c in r.operands(v-ro))
        i=v-mo
        return tuple(mo+c for c in m.pairs[i]) if i<m.branch_rows else (p.roots[i-m.branch_rows],)
    expected=dict(enumerate(p.periods))
    expected.update((mo+i,life) for i,life in zip(map_rows,map_periods,strict=True))
    for i,h,a,b,rs in r.native_terms():
        if i not in r.pin_ids:
            require(len(rs)==1,"remaining trace has a nonconvex chronological term")
            expected[ro+i]=(a,b)
    original=json.loads((dest/"frontier.json").read_bytes())
    require(not original["cross_aliases"] and len(expected)==original["eligible_words"],"unexpected shared record roles")
    new=CausalCache(),CausalCache()
    tracks=UniformCache(64)
    plans=("64","quarter")
    budgets=[[],[]]
    history=[[],[]]
    active=Reachable(children)
    public=set()
    spans={}
    sample_dates={0,len(dates)//4,len(dates)//2,3*len(dates)//4,len(dates)-1}
    sample_checks=[0,0]
    planning=[0.,0.]
    traversal=0.
    track_time=0.
    for t,n in enumerate(dates):
        roots=[ro+r.root_ids[t]]
        if m.root_ids[t+1]:
            roots.append(mo+m.root_ids[t+1]-1)
        require(not new[0].seen.intersection(roots),"a previously charged term became a new free public root")
        public.update(roots)
        tic=process_time()
        born,retired=active.update(roots)
        birth=[v for v in born if v not in public]
        deaths=[v for v in retired if v not in public]
        traversal+=process_time()-tic
        for v in birth:
            require(v not in spans,"a retired term returned")
            spans[v]=[t,None]
        for v in deaths:
            spans[v][1]=t-1
        live=len(new[0].live)+len(birth)-len(deaths)
        tic=process_time()
        tracks.publish(birth,deaths)
        track_opt=tracks.minimum_words()
        track_time+=process_time()-tic
        for j,(state,b) in enumerate(zip(new,(64,live//4),strict=True)):
            budgets[j].append(b)
            tic=process_time()
            optimum=state.publish(b,birth,deaths)
            planning[j]+=process_time()-tic
            if j==0:
                require(track_opt==optimum,"uniform online tracks and the complete causal optimum disagree")
            stored=len(state.retired_retained)+len(state.live)
            require(len(state.live)==live and 0<=stored-optimum==state.live_omissions<=b,"incorrect live overhead")
            history[j].append([optimum,stored,live,b])
            if t in sample_dates:
                ids=[v for v,(a,z) in expected.items() if a<=t]
                periods=[(expected[v][0],min(t,expected[v][1])) for v in ids]
                bank=state.exact_bank()
                control=minimum_cache(periods,budgets[j])
                work=missing_counts(periods,[v in bank for v in ids],t+1)
                require(len(bank)==sum(control)==optimum and all(x<=y for x,y in zip(work,budgets[j],strict=True)),
                        "retirement-only bank failed a real prefix or past-date budget")
                sample_checks[j]+=1
    require({v:(a,len(dates)-1 if b is None else b) for v,(a,b) in spans.items()}==expected,
            "an observed old-to-new root transition differs from the independently reconstructed calendar")
    result={}
    for j,name in enumerate(plans):
        state=new[j]
        mask=state.exact_bank()
        require(len(mask)==original["profiles"][name]["digest_words"],"online final capacity differs from joint optimum")
        code="whole-"+name+"-causal"
        dm=bytearray(mo+i in mask for i in map_rows)
        pm=bytearray(i in mask for i in range(mo))
        mfile=write_cache(m,folder/code,pins,map_rows,dm)
        pfile=write_posting_cache(m,p,folder/(code+"-posts"),pm)
        rids=sorted(r.pin_ids|{v-ro for v in mask if v>=ro})
        (dest/(code+"-raw-ids")).write_bytes(cbor.encode(rids))
        result[name]=dict(paid=len(mask),prefix_history=history[j],independent_primal_cuts=sample_checks[j],
                          max_extra_live=max(h[1]-h[0] for h in history[j]),planning_cpu=planning[j],
                          map_and_post_bank=sum(mfile.values())+sum(pfile.values()),
                          proved_work=missing_counts(list(expected.values()),[i in mask for i in expected],len(dates)))
    report=dict(source_records=dates[-1],root_changes=len(dates),unique_candidates=len(spans),
                ref_events=active.edges,observed_transition_cpu=traversal,verified_uniform_track_cpu=track_time,profiles=result)
    (dest/"causal.json").write_text(json.dumps(report,indent=2)+"\n")
    print(case,len(dates),len(spans),[(k,v["max_extra_live"],round(v["planning_cpu"],3)) for k,v in result.items()])


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=["tiny",*NAMES])
    case=cli.parse_args().case
    if case=="tiny":tiny()
    else:run(case)
