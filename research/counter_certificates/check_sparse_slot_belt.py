"""Check working-tree rewinds, cross-height range proofs, group-count lower witnesses, and signed source roots."""

import argparse
from itertools import product
import json
from pathlib import Path

from check_binary_batch_optimum import costs,rfc_tree,shapes
from check_peak_rebracketing import left_turns
from check_shifted_group_bridge import slot_candidate
from check_shared_issuance_cover import reject
from ct_cold_disclosure import TreeHash
import nested_postings as hist
from sparse_slot_belt import SlotBelt


def all_peaks(heights,values,join):
    """Independent placement on a small literal binary-address grid, then canonical maximum-prefix peaks."""
    end=0
    buckets={}
    for h,value in zip(heights,values,strict=True):
        w=1<<h
        start=((end+w-1)//w)*w
        buckets[start,w]=value
        end=start+w
    missing=object()
    def expand(a,w):
        if (a,w) in buckets:
            return buckets[a,w]
        if w==1:
            return missing
        l,r=expand(a,w//2),expand(a+w//2,w//2)
        if l is missing:
            return r
        return l if r is missing else join(l,r)
    peaks=[]
    a=0
    for h in reversed(range(end.bit_length())):
        if end>>h&1:
            w=1<<h
            value=expand(a,w)
            if value is not missing:
                peaks.append((h,value))
            a+=w
    return end,peaks


def independent_bag(values,join):
    blocks=[]
    for value in values:
        rank=0
        if len(blocks)>=2 and blocks[-1][0]==blocks[-2][0]:
            rank,b=blocks.pop()
            a=blocks.pop()[1]
            rank+=1
            value=join(a,join(b,value))
        blocks.append((rank,value))
    if not blocks:
        return None
    value=blocks[0][1]
    for _,block in blocks[1:]:
        value=join(value,block)
    return value


def exhaustive():
    checked=profiles=largest=lifetime=0
    native=(None,rfc_tree(3),rfc_tree(5),rfc_tree(9))
    hlist=tuple(costs(v)[1] for v in native)
    join=lambda l,r:(l,r)
    for length in range(1,6):
        for ids in product(range(len(native)),repeat=length):
            belt=SlotBelt(join)
            values=[native[i] for i in ids]
            heights=[hlist[i] for i in ids]
            for j,(h,v) in enumerate(zip(heights,values,strict=True),1):
                got=belt.append(h,v)
                end,peaks=all_peaks(heights[:j],values[:j],join)
                assert end==belt.virtual and peaks==[(k,v) for k,v,_ in belt.frontier]
                assert got==independent_bag([v for _,v in peaks],join)
                assert belt.carries<=belt.pops<=belt.pushes<=2*j and belt.bag_joins<=3*belt.pushes
                checked+=1
            opt=costs(slot_candidate(values))
            actual=costs(belt.root)
            gap=max(x-y for x,y in zip(actual,opt,strict=True))
            assert 0<=gap<=max(0,2*((len(belt.frontier)+1).bit_length()-1)-2)
            largest=max(largest,gap)
            lifetime=max(lifetime,belt.carries+belt.bag_joins)
            profiles+=1
    return dict(native_prefixes=checked,all_k_profiles=profiles,maximum_extra=largest,max_hashes_in_small_sequences=lifetime)


def line():
    states={frozenset()}
    table=[]
    examined=0
    for g in range(1,7):
        choices=[]
        for shape in shapes(g):
            if left_turns(shape)>2:
                continue
            names=iter(range(g))
            seen=set()
            def emit(t):
                if t is None:
                    return next(names)
                value=emit(t[0]),emit(t[1])
                seen.add(value)
                return value
            emit(shape)
            choices.append(seen)
        states={prev|s for prev in states for s in choices}
        def history(parents):
            depth=[0]
            length=0
            for i,p in enumerate(parents,1):
                depth.append(depth[p]+1)
                length+=i-p
            return length+sum(depth)-2*g
        best=min(history(v) for v in product(*(range(i) for i in range(1,g+1))))
        assert best==min(map(len,states))
        table.append(best)
        examined+=len(states)
    # A long descending family keeps its original left-to-right sequence of atomic peaks.
    belt=SlotBelt(TreeHash.join)
    turns=SlotBelt(lambda old,new:max(old+1,new))
    count=1024
    full={}
    for i in range(count):
        belt.append(count-i-1,TreeHash.leaf(i.to_bytes(4,"big")))
        rank=turns.append(count-i-1,0)
        n=i+1
        if n>1 and (n+1)&n==0:
            assert rank==(n+1).bit_length()-2
            full[n]=rank-1
    assert len(belt.frontier)==count and belt.pops==0 and belt.bag_joins<=3*count
    return dict(outer_archive_sets=examined,optimum_one_extra=table,
                symbolic_decreasing_groups=count,skew_bag_hashes=belt.bag_joins,
                virtual_address_bits=belt.virtual.bit_length(),descending_exact_excess=full)


def signed(case):
    import checkpoint_manifest as manifest
    from check_shared_window_service import open128
    import shared_manifest_source as src
    d=open128(case)
    frames=src.from_binary_job(d.trust,(d.graph/"ordinary/binary.input").read_bytes())
    receipt=Path("tmp/recursive-source-2026-11-20")/("source-"+case)/str(len(frames))/"source.receipt"
    certified=src.open_frames(src.authenticate(d.trust,receipt,d.host),frames,d.signature,d.notes)
    nodes={}
    queries=[]
    for i,m in enumerate(certified.manifests,1):
        original,handles=manifest.make(d.trust.policy,m.base,d.raw[m.base:m.base+m.count],d.labels[m.base:m.base+m.count])
        assert m==original
        for (k,group),(key,source_ref) in zip(handles,m.rows,strict=True):
            assert k==key and group.ref==source_ref
            belt=nodes.setdefault(k,SlotBelt())
            root=belt.append_original(group)
            for lo,hi in ((0,m.base+m.count),(m.base,m.base+m.count),(root.ref.first,root.ref.first+1)):
                for last in (False,True):
                    tape=hist.prove([root],lo,hi,last)
                    queries.append((k,root.ref,lo,hi,last,tape))
    from ct_balance_log import route
    values={}
    for p,labels in enumerate(d.labels):
        for label in set(labels):
            values.setdefault(route(label),[]).append(p)
    for k,ref,lo,hi,last,tape in queries:
        result=hist.read((ref,),lo,hi,last,tape)
        expected=[(i,TreeHash.leaf(d.raw[i])) for i in values[k] if lo<=i<hi]
        assert result==tuple(expected[-1:] if last else expected)
        if tape:
            reject(lambda:hist.read((ref,),lo,hi,last,tape[:-1]))
    return dict(case=case,original_signed_size=certified.binary[2],source_frames=len(frames),
                groups=sum(b.groups for b in nodes.values()),occurrences=sum(b.root.ref.count for b in nodes.values()),
                retained_virtual_positions=sum(b.virtual for b in nodes.values()),historical_semantic_openings=len(queries),
                peak_pushes=sum(b.pushes for b in nodes.values()),peak_pops=sum(b.pops for b in nodes.values()),
                canonical_join_hashes=sum(b.carries for b in nodes.values()),skew_join_hashes=sum(b.bag_joins for b in nodes.values()))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("geometry","line","sabre","go"))
    a=parser.parse_args().action
    print(json.dumps(exhaustive() if a=="geometry" else line() if a=="line" else signed(a),sort_keys=True))
