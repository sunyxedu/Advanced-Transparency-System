"""Check bounded peak hierarchy construction, exact native hash prices and old signed-original prefix links."""

import argparse
from itertools import combinations
from fractions import Fraction
import json
from types import SimpleNamespace

from ackermann_peak_log import FixedPhaseLayout, Layout, Log, Schedule, TunedLayout, best_phase, capacity
import banded_peak_log as bands
from binary_batch_cost import minimax_internal_hashes, peak_batch_witness
from buffered_belt_log import BufferedLayout, BufferedLog, belt_at
from check_banded_peak_log import cut_counts, extra, reject
from check_binary_batch_optimum import costs, rfc_tree
from ct_cold_disclosure import TreeHash
from ct_publication_cost import internal_hashes
from linear_belt import Manager
from nested_peak_log import NestedLayout, NestedLog


class Meter(TreeHash):
    calls=0

    @classmethod
    def join(cls,left,right):
        cls.calls+=1
        return TreeHash.join(left,right)


def u(level,x,limit):
    if x>=limit:
        return limit
    if level==0:
        return min(2*x,limit)
    value=x
    for _ in range(x):
        value=u(level-1,value,limit)
        if value==limit:
            break
    return value


def full_shape(node):
    if node.left is None:
        return rfc_tree(node.size)
    return full_shape(node.left),full_shape(node.right)


def every_k(layout,n,*,direct=False):
    block=layout.tree(n)
    profile=cut_counts(block)
    witness=peak_batch_witness(block)
    assert witness.extra==extra(n,profile)
    literal=costs(full_shape(block)) if direct else None
    worst=0
    for k in range(1,n+1):
        value=min(k*j+m-1 for j,m in enumerate(profile))
        if literal is not None:
            assert literal[k]==value
        worst=max(worst,value-minimax_internal_hashes(n,k))
    assert worst==witness.extra<=layout.schedule(n.bit_length()).rank-1
    return worst


def theory():
    tested=layout_checks=all_k=partition_checks=0
    for budget in (256,512,1024):
        for rank in range(1,5):
            for limit in (1,17,64,4096,1<<24,1<<65):
                assert capacity(rank,budget,limit)>=u(rank-1,budget//16,limit)
                tested+=1
    for width in range(1,11):
        prices=[]
        for mask in range(1<<(width-1)):
            starts=(0,*(a for a in range(1,width) if mask>>(a-1)&1))
            prices.append(Schedule(width,2,32,starts=starts).phase_folds())
            partition_checks+=1
        assert best_phase(width)[0]==min(prices)
    for layout in (Layout(24),Layout(32),Layout(32,3),Layout(),TunedLayout(32),FixedPhaseLayout(32)):
        for width in range(1,65):
            s=layout.schedule(width)
            assert len(s.bands)<=2*width-1
            if type(layout) is Layout:
                assert capacity(s.rank,layout.budget,width)==width
            density=sum(Fraction(len(p.children) if p.children else p.end-p.start,1<<p.start)
                        for p in s.bands)
            assert density<=layout.budget
            if type(layout) is Layout and s.rank>layout.minimum_rank:
                assert capacity(s.rank-1,layout.budget,width)<width
            assert all(s.bands[s.at_height[h]].start<=h<s.bands[s.at_height[h]].end for h in range(width))
            for i,p in enumerate(s.bands):
                if p.children:
                    parts=[s.bands[c] for c in p.children]
                    assert len(parts)>=2 and parts[0].start==p.start and parts[-1].end==p.end
                    assert all(a.end==b.start for a,b in zip(parts,parts[1:]))
                    assert all(s.parent[c]==i for c in p.children)
            layout_checks+=1
        for n in range(1,129):
            every_k(layout,n,direct=True)
            all_k+=n
        for n in ((1<<32)-1,(1<<63)+537,(1<<64)-1):
            witness=peak_batch_witness(layout.tree(n))
            assert witness.extra<=layout.schedule(n.bit_length()).rank-1
    assert capacity(2,16,100)==5 and capacity(3,16,100)==5
    return dict(capped_ackermann_values=tested,height_layouts=layout_checks,direct_all_k=all_k,
                exact_phase_partitions=partition_checks,
                physical_rank_changes={str(b):[(w,Layout(b).schedule(w).rank) for w in range(1,65)
                   if w==1 or Layout(b).schedule(w).rank!=Layout(b).schedule(w-1).rank] for b in (24,32,256)})


def tuned_bands(h):
    """Cheapest fixed right-comb partition on all original sizes 1..2^h under exact native join counts."""
    n=1<<h
    price=[0]
    previous=[]
    for b in range(1,h+1):
        def band(a):
            width=b-a
            return (width*(n>>(a+1)) + n-(n>>width)-2*(n>>a)+2*(n>>b))
        total,a=min((price[a]+band(a),a) for a in range(b))
        previous.append(a)
        price.append(total)
    starts=[]
    stop=h
    while stop:
        stop=previous[stop-1]
        starts.append(stop)
    return bands.Layout(tuple(reversed(starts))),price[h]+n-1


def record(n):
    return n.to_bytes(4,"big")


def stream(horizon):
    assert 128<=horizon<1<<32
    profiles={"b24":Layout(24),"b32":Layout(32),"b256":Layout(),"forced_r3_b32":Layout(32,3),
              "tuned_b32":TunedLayout(32),"best_phase_right":FixedPhaseLayout(32)}
    checked=proofs=links=0
    reports={}
    for name,layout in profiles.items():
        log=Log(layout,domain=Meter)
        reference=bands.Layout()
        roots=[TreeHash.empty]
        total=peak=largest=phase_folds=checked_phases=0
        old_phase=None
        snapshots={}
        for n in range(1,horizon+1):
            before=Meter.calls
            roots.append(log.append(record(n)))
            delta=Meter.calls-before
            assert delta<=(n-1).bit_count()
            if old_phase is not log.current:
                if old_phase is not None:
                    assert phase_folds==old_phase.phase_folds()
                    checked_phases+=1
                old_phase=log.current
                phase_folds=0
            phase_folds+=delta-((n&-n).bit_length()-1)
            total+=delta
            peak=max(peak,delta)
            tree=layout.tree(n)
            excess=peak_batch_witness(tree).extra
            assert excess<=log.current.rank-1
            largest=max(largest,excess)
            if n<256 or n&(n-1)==0 or n%523==0:
                pairs=[(1<<h,v) for h,v in reversed(list(enumerate(log.tree.peaks))) if v is not None]
                assert layout.assemble(pairs,TreeHash.join)==roots[n]
                checked+=1
            if n in (128,1024,4096,65535,horizon):
                snapshots[n]=dict(total_hashes=total,rank=log.current.rank,excess=excess)
        for n in range(1,12):
            for k in range(1,n+1):
                maximum=0
                for ids in combinations(range(n),k):
                    payload=tuple(record(i+1) for i in ids)
                    path=log.prove_batch(n,ids)
                    bands.verify_batch(layout,n,roots[n],ids,payload,path)
                    maximum=max(maximum,len(path)+k-1)
                    proofs+=1
                assert maximum==costs(full_shape(layout.tree(n)))[k]
        for n in sorted({32,63,64,95,109,127,128,horizon//2,horizon-1,horizon}):
            ids=tuple(sorted({0,n//3,n-1}))
            payload=tuple(record(i+1) for i in ids)
            p=log.prove_batch(n,ids)
            bands.verify_batch(layout,n,roots[n],ids,payload,p)
            reject(lambda:bands.verify_batch(layout,n,roots[n],ids,(b"bad",*payload[1:]),p))
            reject(lambda:bands.verify_batch(layout,n,roots[n],ids,payload,p+(TreeHash.empty,)))
            proofs+=1
            for old in sorted({0,n//3,n-1,n}):
                for new_layout in (layout,reference):
                    native=roots[n] if new_layout==layout else log.tree.at(n).root
                    witness=log.link(old,n,new_layout=new_layout)
                    bands.verify_link(layout,old,roots[old],new_layout,n,native,witness)
                    if witness:
                        reject(lambda:bands.verify_link(layout,old,roots[old],new_layout,n,native,witness[:-1]))
                    links+=1
        exact={n:every_k(layout,n) for n in sorted({109,horizon-1,horizon})}
        reports[name]=dict(hashes=total,max_append=peak,max_batch_excess=largest,
                           verified_phase_prices=checked_phases,
                           phase_dp_intervals=(sum(i*(i+1)//2 for i in range(1,horizon.bit_length()+1))
                                               if isinstance(layout,(TunedLayout,FixedPhaseLayout)) else 0),
                           snapshots=snapshots,all_k_at=exact,persistent_perfect_digests=sum(map(len,log.tree.layers)),
                           peak_layout_slots=len(log.current.bands)+len(log.current.at_height))
    controls={"rfc":bands.Log(bands.Layout(),domain=Meter),
              "right_bands":bands.Log(bands.Layout.growing(),domain=Meter),
              "left_bands":bands.Log(bands.Layout.growing(forward=True),domain=Meter),
              "buffered_mmb":BufferedLog(BufferedLayout(),domain=Meter),
              "nested_bands":NestedLog(NestedLayout.growing(),domain=Meter)}
    if horizon.bit_count()==1:
        optimal,predicted=tuned_bands(horizon.bit_length()-1)
        controls["best_fixed_right"]=bands.Log(optimal,domain=Meter)
    selected=sorted({109,127,*(i for i in (1023,4095,32767,65535) if i<=horizon),horizon-1,horizon})
    for name,log in controls.items():
        total=peak=0
        for n in range(1,horizon+1):
            before=Meter.calls
            log.append(record(n))
            now=Meter.calls-before
            total+=now
            peak=max(peak,now)
        costs_at={n:extra(n,cut_counts(log.layout.tree(n))) for n in selected}
        reports[name]=dict(hashes=total,max_append=peak,all_k_at=costs_at)
    if horizon.bit_count()==1:
        assert reports["best_fixed_right"]["hashes"]==predicted
        reports["best_fixed_right"]["starts"]=optimal.starts
    belt=Manager(Meter,False,horizon)
    total=peak=0
    for n in range(1,horizon+1):
        before=Meter.calls
        belt.append_leaf(TreeHash.leaf(record(n)))
        now=Meter.calls-before
        total+=now
        peak=max(peak,now)
    reports["mmb"]=dict(hashes=total,max_append=peak,all_k_at={n:extra(n,cut_counts(belt_at(0,n))) for n in selected})
    assert reports["rfc"]["hashes"]==internal_hashes(range(1,horizon+1))==reports["b256"]["hashes"]
    if horizon.bit_count()==1:
        assert reports["tuned_b32"]["hashes"]<=min(reports[name]["hashes"] for name in ("b32","best_phase_right"))
    return dict(heads=horizon,independent_root_builds=checked,historical_openings=proofs,checked_links=links,
                native_operation_counts=reports)


def anchored(data,layout):
    sample=128
    n=109
    rfc=bands.Layout()
    log=Log(layout)
    roots=[TreeHash.empty,*[log.append(row) for row in data.raw[:sample]]]
    sample_root=data.tree.at(sample).root
    assert roots[n]!=data.tree.at(n).root
    native=log.link(n,sample,new_layout=rfc)
    bands.verify_link(layout,n,roots[n],rfc,sample,sample_root,native)
    other=log.link(n,n,new_layout=rfc)
    bands.verify_link(layout,n,roots[n],rfc,n,data.tree.at(n).root,other)
    prior=log.link(63,n)
    bands.verify_link(layout,63,roots[63],layout,n,roots[n],prior)
    ids=(0,17,42,n-1)
    query=log.prove_batch(n,ids)
    payload=tuple(data.raw[i] for i in ids)
    bands.verify_batch(layout,n,roots[n],ids,payload,query)
    reject(lambda:bands.verify_batch(layout,n,roots[n],ids,payload[:-1]+(b"bad",),query))
    reject(lambda:bands.verify_link(layout,n,roots[n],rfc,sample,sample_root,native[:-1]))
    return dict(at=n,alternate_root=roots[n].hex(),
                original_at_same_size=data.tree.at(n).root.hex(),to_rfc128_hashes=len(native),
                same_size_hashes=len(other),history_63_109_hashes=len(prior),inclusion_hashes=len(query),
                returned_bytes=sum(map(len,payload)),max_all_k_excess=every_k(layout,n,direct=True))


def authentic(case):
    from check_shared_window_service import open128
    from detached_graph_read import signed_link
    data=open128(case)
    raw=data.tree.at(128).root
    signed,head=signed_link(data.trust.origin,data.signature,SimpleNamespace(size=128,raw=raw),data.notes)
    return dict(case=case,original_signed_size=signed,original_signed_root=head.hex(),indexed_size=128,
                original_rfc128_root=raw.hex(),budget24=anchored(data,Layout(24)),
                tuned_budget32=anchored(data,TunedLayout(32)))


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("theory","stream","sabre","go"))
    cli.add_argument("--heads",type=int,default=65536)
    a=cli.parse_args()
    result=theory() if a.action=="theory" else stream(a.heads) if a.action=="stream" else authentic(a.action)
    print(json.dumps(result,sort_keys=True))
