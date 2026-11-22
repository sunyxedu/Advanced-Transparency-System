"""Price bounded native peak shapes by enumeration, real online SHA calls, history proofs and signed originals."""

import argparse
from functools import cache
from itertools import combinations
import json
from types import SimpleNamespace

from ackermann_peak_log import Log
import banded_peak_log as native
from binary_batch_cost import minimax_internal_hashes, peak_batch_witness
from check_ackermann_peak_log import Meter, every_k, full_shape, record
from check_banded_peak_log import reject
from check_binary_batch_optimum import costs, shapes
from check_peak_rebracketing import left_turns
from ct_cold_disclosure import TreeHash
from optimal_peak_phase import BoundedLayout, OptimalLayout, compile_phase, partial_weight, phase_weight
from rank_page_cover import Directory


@cache
def previous_phases(width,rank):
    return sum(compile_phase(w,rank).price for w in range(1,width))


def true_cost(n,rank):
    if not n:
        return 0,0
    width=n.bit_length()
    common=n-n.bit_count()+previous_phases(width,rank)
    chosen=compile_phase(width,rank)
    return common+chosen.through(n),common+compile_phase(width,rank,through=n).price


def exhaust():
    archives=partial_checks=range_checks=0
    for width in range(1,8):
        lo=1<<(width-1)
        store=Directory(TreeHash,True)
        for n in range(1,2*lo):
            store.append_leaf(TreeHash.leaf(record(n)))
        inputs=[]
        for n in range(lo,2*lo):
            at=0
            peaks=[]
            for h in reversed(range(width)):
                if n>>h&1:
                    peaks.append(store.layers[h][at>>h])
                    at+=1<<h
                else:
                    peaks.append(None)
            inputs.append(peaks)
        minimum={}
        for shape in shapes(width):
            left=left_turns(shape)
            nodes=set()
            def materialize(s,leaves):
                if s is None:
                    return next(leaves)
                high,low=materialize(s[0],leaves),materialize(s[1],leaves)
                if high is None or low is None:
                    return low if high is None else high
                value=TreeHash.join(high,low)
                nodes.add(value)
                return value
            for n,peaks in enumerate(inputs,lo):
                materialize(shape,iter(peaks))
                for r in range(max(1,left),width+1):
                    key=n,r
                    minimum[key]=min(minimum.get(key,len(nodes)),len(nodes))
            archives+=1
        for (n,r),price in minimum.items():
            achieved=compile_phase(width,r,through=n)
            assert achieved.price==price==achieved.through(n)
            if n==2*lo-1:
                public=compile_phase(width,r)
                assert public.price==price==public.phase_folds()
            partial_checks+=1
        for a in range(width):
            for b in range(a+1,width):
                for e in range(b+1,width+1):
                    running=0
                    for n in range(lo,2*lo):
                        cut=(n&-n).bit_length()-1
                        running+=int(a<=cut<b and bool(n&((1<<e)-(1<<b))))
                        assert partial_weight(width,a,b,e,n)==running
                        range_checks+=1
                    assert phase_weight(width,a,b,e)==running
    # The online shape minimizes the whole phase and can pay extra when a horizon stops early.
    assert compile_phase(6,3).through(60)==33 and compile_phase(6,3,through=60).price==32
    return dict(candidate_sha_archives=archives,partial_optimum_checks=partial_checks,
                direct_native_tariffs=range_checks,rank3_partial_example=[60,33,32])


def history(log,roots,positions):
    checks=links=invalid=0
    layout=log.layout
    rfc=native.Layout()
    for n in range(1,12):
        exact=costs(full_shape(layout.tree(n)))
        for k in range(1,n+1):
            best=0
            for ids in combinations(range(n),k):
                values=tuple(positions[i] for i in ids)
                path=log.prove_batch(n,ids)
                native.verify_batch(layout,n,roots[n],ids,values,path)
                best=max(best,len(path)+k-1)
                checks+=1
            assert best==exact[k]
    for n in sorted({31,56,60,63,109,120,len(roots)-2,len(roots)-1}):
        ids=tuple(sorted({0,3,n//2,n-1}))
        values=tuple(positions[i] for i in ids)
        path=log.prove_batch(n,ids)
        native.verify_batch(layout,n,roots[n],ids,values,path)
        reject(lambda:native.verify_batch(layout,n,roots[n],ids,(b"corrupt",*values[1:]),path))
        invalid+=1
        checks+=1
        for old in sorted({0,n//3,n-1,n}):
            for target in (layout,rfc):
                claimed=roots[n] if target==layout else log.tree.at(n).root
                edge=log.link(old,n,new_layout=target)
                native.verify_link(layout,old,roots[old],target,n,claimed,edge)
                if edge:
                    reject(lambda:native.verify_link(layout,old,roots[old],target,n,claimed,edge[:-1]))
                    invalid+=1
                links+=1
    return checks,links,invalid


def stream(limit):
    assert 128<=limit<1<<32
    results={}
    raw=tuple(record(i) for i in range(1,limit+1))
    for name,layout in [(f"r{r}",BoundedLayout(r)) for r in (1,2,3,4,64)]+[("adaptive",OptimalLayout())]:
        log=Log(layout,domain=Meter)
        roots=[TreeHash.empty]
        total=maximum=visits=in_phase=previous_visits=phases=candidates=0
        current=None
        max_excess=0
        for n,v in enumerate(raw,1):
            before=Meter.calls
            roots.append(log.append(v))
            step=Meter.calls-before
            if current is not log.current:
                if current is not None:
                    assert in_phase==current.price==current.phase_folds()
                    # Count internal-node visits, independently of whether both siblings were active.
                    assert visits-previous_visits<=4*current.price
                    phases+=1
                current=log.current
                candidates+=current.candidates
                in_phase=0
                previous_visits=visits
            ctz=(n&-n).bit_length()-1
            i=current.at_height[ctz]
            while current.parent[i] is not None:
                visits+=1
                i=current.parent[i]
            in_phase+=step-ctz
            total+=step
            maximum=max(maximum,step)
            assert step<=(n-1).bit_count()
            if n<=256 or n%269==0 or not n&(n-1) or not (n+1)&n:
                pairs=[(1<<h,x) for h,x in reversed(list(enumerate(log.tree.peaks))) if x is not None]
                assert layout.assemble(pairs,TreeHash.join)==roots[n]
            if n<256 or n%1021==0 or not (n+1)&n:
                extra=peak_batch_witness(layout.tree(n)).extra
                assert extra<=current.rank-1
                max_excess=max(max_excess,extra)
        # Each full-ones head realizes every possible peak of its phase. For a partial final phase
        # this evaluates the ranks of all surviving pruned skeletons directly.
        for n in range(1<<(limit.bit_length()-1),limit+1):
            max_excess=max(max_excess,peak_batch_witness(layout.tree(n)).extra)
        assert in_phase==current.through(limit)
        checks,links,rejected=history(log,roots,raw)
        rank=layout.rank if isinstance(layout,BoundedLayout) else current.rank
        if isinstance(layout,BoundedLayout):
            active,clairvoyant=true_cost(limit,rank)
            assert total==active
        else:
            clairvoyant=total-current.through(limit)+compile_phase(current.width,rank,through=limit).price
        results[name]=dict(total_hashes=total,worst_append=maximum,internal_node_visits=visits,
                           intervals_considered=candidates,verified_full_phases=phases,
                           best_same_rank_partial=clairvoyant,max_batch_excess=max_excess,
                           exact_all_k_at={n:every_k(layout,n,direct=n<129) for n in sorted({109,limit-1,limit})},
                           inclusion_checks=checks,links=links,negatives=rejected,live_layout_nodes=len(current.bands),
                           layout_height_words=len(current.at_height))
    assert results["r64"]["total_hashes"]==2*limit-limit.bit_count()-limit.bit_length()
    return dict(limit=limit,layouts=results)


def signed(case):
    from check_shared_window_service import open128
    from detached_graph_read import signed_link
    d=open128(case)
    tip=d.tree.at(128).root
    size,signed_hash=signed_link(d.trust.origin,d.signature,SimpleNamespace(size=128,raw=tip),d.notes)
    results={}
    for rank in (1,2,3,4):
        layout=BoundedLayout(rank)
        log=Log(layout,domain=Meter)
        roots=[TreeHash.empty]
        counts=[0]
        for v in d.raw[:128]:
            before=Meter.calls
            roots.append(log.append(v))
            counts.append(counts[-1]+Meter.calls-before)
        actual={}
        for n in sorted({v.size for v in d.views["ordinary"]}|{60,109,120}):
            cost,best=true_cost(n,rank)
            assert counts[n]==cost
            actual[n]=(cost,best)
        n=109
        ids=(0,17,42,108)
        values=tuple(d.raw[i] for i in ids)
        p=log.prove_batch(n,ids)
        native.verify_batch(layout,n,roots[n],ids,values,p)
        reject(lambda:native.verify_batch(layout,n,roots[n],ids,values[:-1]+(b"wrong",),p))
        bridge=log.link(n,128,new_layout=native.Layout())
        native.verify_link(layout,n,roots[n],native.Layout(),128,tip,bridge)
        reject(lambda:native.verify_link(layout,n,roots[n],native.Layout(),128,tip,bridge[:-1]))
        old=log.link(63,n)
        native.verify_link(layout,63,roots[63],layout,n,roots[n],old)
        forecast,best_forecast=true_cost(size,rank)
        official_phase=layout.schedule(size.bit_length())
        results[rank]=dict(root=roots[n].hex(),same_as_rfc109=roots[n]==d.tree.at(n).root,inclusion=len(p),
                           signed_prefix_bridge=len(bridge),previous_bridge=len(old),actual_and_partial_optima=actual,
                           max_excess_at_109=every_k(layout,n,direct=True),
                           forecast_through_signed_size=forecast,partial_optimum_through_signed_size=best_forecast,
                           full_signed_phase_folds=official_phase.price,
                           actual_signed_phase_folds=official_phase.through(size),
                           batch_excess_at_signed_size=peak_batch_witness(layout.tree(size)).extra)
    return dict(case=case,official_signed_size=size,official_signed_root=signed_hash.hex(),
                independently_anchored_rfc128=tip.hex(),sample_raw_bytes=sum(len(d.raw[i]) for i in (0,17,42,108)),
                layouts=results)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("exhaust","stream","sabre","go"))
    p.add_argument("--heads",type=int,default=65536)
    args=p.parse_args()
    table=exhaust() if args.action=="exhaust" else stream(args.heads) if args.action=="stream" else signed(args.action)
    print(json.dumps(table,sort_keys=True))
