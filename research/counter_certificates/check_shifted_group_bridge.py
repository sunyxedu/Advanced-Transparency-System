"""Check aligned-source rebasing against actual native hashes and the cost of keeping original groups intact."""

import argparse
from bisect import bisect_left
from dataclasses import replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path

from binary_batch_cost import minimax_internal_hashes
from check_binary_batch_optimum import costs,rfc_tree,shapes
from check_shared_issuance_cover import reject
from ct_cold_disclosure import TreeHash
import nested_postings as hist
from optimal_peak_phase import BoundedLayout, OptimalLayout
import shifted_group_bridge as bridge


def roots(block,offset,atoms):
    refs={}
    def visit(v):
        a=v.start+offset
        if v.size==1:
            value=atoms[a]
        else:
            left,right=v.children()
            value=hist.join(visit(left),visit(right))
        refs[a,v.size]=value
        return value
    if block is not None:
        visit(block)
    return refs


def common(block,offset,local,target):
    if block is None:
        return ()
    p=block.start+offset,block.size
    if p in target and target[p]==local[p]:
        return (p,)
    assert block.size>1
    return sum((common(c,offset,local,target) for c in block.children()),())


def random_atoms(n,*,dense=False):
    return tuple(hist.atom(i if dense else i+i*i//5,TreeHash.leaf(i.to_bytes(8,"big"))) for i in range(n))


def geometries():
    atoms=random_atoms(64)
    combinations=wire_checks=suffix_splits=0
    first_split=None
    for layout in (bridge.RFC,BoundedLayout(2),OptimalLayout(),BoundedLayout(4)):
        targets={n:roots(layout.tree(n),0,atoms) for n in range(1,len(atoms)+1)}
        for old in range(25):
            past=layout.tree(old)
            for length in range(1,33):
                end=old+length
                original=bridge.RFC.tree(length)
                local=roots(original,old,atoms)
                left,right=bridge.parts(old,length,layout,layout)
                assert left==common(past,0,targets.get(old,{}),targets[end])
                assert right==common(original,old,local,targets[end])
                if old:
                    B=old&-old
                    minimal=(length+B-1)//B
                    assert minimal<=len(right)<=length//B+(length%B).bit_count()
                    if layout==bridge.RFC:
                        assert len(right)==minimal
                    if len(right)>minimal:
                        suffix_splits+=1
                        if first_split is None:
                            first_split=(old,length,minimal,len(right))
                combinations+=1
                if old%7==0 and length%5==0:
                    a,b,c,wire=bridge.prove(atoms[:old],atoms[old:end],layout,layout)
                    assert bridge.verify(a,b,c,wire,layout,layout)==c
                    reject(lambda:bridge.verify(a,b,c,wire+b"x",layout,layout))
                    if wire:
                        reject(lambda:bridge.verify(a,b,c,wire[:-1],layout,layout))
                    reject(lambda:bridge.verify(a,replace(b,root=bytes(32)),c,wire,layout,layout))
                    wire_checks+=1
    dense=random_atoms(2048,dense=True)
    fixtures={}
    for old,length in ((1,1024),(1024,1024),(4,9),(24,13)):
        a,b,c,w=bridge.prove(dense[:old],dense[old:old+length])
        bridge.verify(a,b,c,w)
        left,right=bridge.parts(old,length)
        sizes=[]
        for stride in (1,2):
            known={i:TreeHash.leaf(i.to_bytes(8,"big")) for i in range(0,old+length,stride)}
            a,b,c,shared=bridge.prove(dense[:old],dense[old:old+length],raw_hashes=known)
            bridge.verify(a,b,c,shared,raw_hashes=known)
            sizes.append(len(shared))
            if len(shared)<len(w):
                corrupt=dict.fromkeys(known,bytes(32))
                reject(lambda:bridge.verify(a,b,c,shared,raw_hashes=corrupt))
        fixtures[str((old,length))]=dict(old=len(left),incoming=len(right),bytes=len(w),
                                         all_prepaid=sizes[0],alternate_positions_prepaid=sizes[1])
    assert fixtures["(1, 1024)"]["bytes"]==32*1024 and fixtures["(1024, 1024)"]["bytes"]==0
    assert fixtures["(1, 1024)"]["all_prepaid"]==0 and fixtures["(1, 1024)"]["alternate_positions_prepaid"]==32*512
    return dict(native_shape_pairs=combinations,actual_codec_checks=wire_checks,extra_tail_splits=suffix_splits,
                first_split=first_split,controlled_native=fixtures)


def compose(outer,groups):
    if outer is None:
        return next(groups)
    return compose(outer[0],groups),compose(outer[1],groups)


def slot_candidate(groups):
    """Independent layout by the first differing virtual address bit; unused slots collapse."""
    start=end=0
    spans=[]
    for tree in groups:
        w=1<<costs(tree)[1]
        start=((end+w-1)//w)*w
        end=start+w
        spans.append((start,end))
    starts=[a for a,_ in spans]
    def assemble(a,b):
        if a+1==b:
            return groups[a]
        low,high=spans[a][0],spans[b-1][1]-1
        bit=(low^high).bit_length()-1
        boundary=((low>>bit)+1)<<bit
        at=bisect_left(starts,boundary,a,b)
        assert a<at<b
        return assemble(a,at),assemble(at,b)
    return assemble(0,len(groups))


def slot_checks():
    options=tuple(t for n in range(1,4) for t in shapes(n))+(rfc_tree(4),)
    families=outer_shapes=0
    for g in range(1,5):
        for groups in product(options,repeat=g):
            profile=costs(slot_candidate(groups))
            mins=list(profile)
            for outer in shapes(g):
                actual=costs(compose(outer,iter(groups)))
                mins=[min(x,y) for x,y in zip(mins,actual,strict=True)]
                outer_shapes+=1
            assert tuple(mins)==profile
            families+=1
    exact={}
    for k in range(1,7):
        h=(2*k).bit_length()+2
        big=1+(1<<(h-1))
        groups=(None,rfc_tree(big))*k+(None,)
        n=k*big+k+1
        expected=minimax_internal_hashes(n,k)
        actual=costs(slot_candidate(groups))[k]
        assert expected==k*h and actual-expected==2*k
        exact[k]=dict(leaves=n,big=big,h=h,free=expected,constrained=actual)
    return dict(group_families=families,ordered_shape_profiles=outer_shapes,tight_additive=exact)


def signed(case):
    import checkpoint_manifest as manifest
    from check_shared_window_service import open128,wanted
    import shared_manifest_source as original
    d=open128(case)
    frames=original.from_binary_job(d.trust,(d.graph/"ordinary/binary.input").read_bytes())
    path=Path("tmp/recursive-source-2026-11-20")/("source-"+case)/str(len(frames))/"source.receipt"
    carry=original.authenticate(d.trust,path,d.host)
    src=original.open_frames(carry,frames,d.signature,d.notes)
    assert src.binary[2:]==d.sources["ordinary"][2:]
    prior_answers=wanted(d,d.requests["ordinary"])
    prepaid={p:TreeHash.leaf(d.raw[p]) for p in {p for output in prior_answers for p,_ in output}}
    results={}
    for name,layout in (("rfc",bridge.RFC),("rank3",OptimalLayout())):
        prior={}
        pinned={}
        reports=[]
        warm=stream_cold=stream_warm=0
        streams={}
        streaming_layout=BoundedLayout(1) if name=="rfc" else layout
        for i,m in enumerate(src.manifests,1):
            same,handles=manifest.make(d.trust.policy,m.base,d.raw[m.base:m.base+m.count],d.labels[m.base:m.base+m.count])
            assert same==m
            for (k,reconstructed),(claimed_key,ref) in zip(handles,m.rows,strict=True):
                assert k==claimed_key and ref==reconstructed.ref
                leaves=[]
                def descend(node):
                    if node.children is None:
                        leaves.append(hist.atom(node.ref.first,node.value))
                    else:
                        for c in node.children:
                            descend(c)
                descend(reconstructed)
                existing=prior.setdefault(k,[])
                a,b,new,proof=bridge.prove(existing,leaves,layout,layout)
                assert a==pinned.get(k) and b==ref
                assert bridge.verify(a,ref,new,proof,layout,layout)==new
                reject(lambda:bridge.verify(a,ref,new,proof+b"!",layout,layout))
                _,_,_,shared=bridge.prove(existing,leaves,layout,layout,raw_hashes=prepaid)
                assert bridge.verify(a,ref,new,shared,layout,layout,raw_hashes=prepaid)==new
                warm+=len(shared)
                if k not in streams:
                    streams[k]=bridge.FlatStream(streaming_layout),bridge.FlatStream(streaming_layout)
                normal,with_output=streams[k]
                plain=bridge.stream_proof(len(existing),reconstructed)
                reused=bridge.stream_proof(len(existing),reconstructed,raw_hashes=prepaid)
                before=normal.size,normal.root,tuple(normal.frontier),tuple(normal.cached),normal.source_joins
                reject(lambda:normal.append(ref,plain,expected=replace(new,root=bytes(32))))
                assert (normal.size,normal.root,tuple(normal.frontier),tuple(normal.cached),normal.source_joins)==before
                assert normal.append(ref,plain,expected=new)==with_output.append(ref,reused,raw_hashes=prepaid,expected=new)
                stream_cold+=len(plain)
                stream_warm+=len(reused)
                old_parts,local=bridge.parts(len(existing),len(leaves),layout,layout)
                reports.append((i,k,len(existing),len(leaves),len(old_parts),len(local),len(proof)))
                existing.extend(leaves)
                pinned[k]=new
        totals=dict(groups=len(reports),occurrences=sum(t[3] for t in reports),bridge_bytes=sum(t[6] for t in reports),
                    actual_occurrence_pieces=sum(t[5] for t in reports),
                    sent_old_pieces=sum(t[4] for t in reports if t[4]>1),
                    sent_new_pieces=sum(t[5] for t in reports if t[5]>1),
                    zero_cost=sum(not t[6] for t in reports),bridge_bytes_with_prepaid_outputs=warm,
                    streaming_bytes=stream_cold,streaming_bytes_with_prepaid_outputs=stream_warm,
                    streaming_carry_hashes=sum(d.perfect_joins for d,_ in streams.values()),
                    streaming_layout_hashes=sum(d.layout_joins for d,_ in streams.values()),
                    streaming_source_joins=sum(d.source_joins for d,_ in streams.values()))
        worst=max(reports,key=lambda t:t[-1])
        totals["largest"]=(worst[0],worst[2],worst[3],*worst[4:])
        totals["per_frame"]=[dict(ordinal=j,groups=sum(t[0]==j for t in reports),
                                   witnesses=sum(t[6] for t in reports if t[0]==j)) for j in range(1,len(frames)+1)]
        results[name]=totals
    return dict(case=case,issued_sizes=[m.base+m.count for m in src.manifests],genuine_raw_image=d.trust.raw_image.hex(),
                original_signed_size=src.binary[2],original_signed_root=src.binary[3].hex(),
                original_carry_receipt_bytes=path.stat().st_size,original_carry_sha256=sha256(path.read_bytes()).hexdigest(),
                additional_authenticated_manifest_bytes=len(original.encode(frames)),bridges=results,
                prior_real_queries=len(prior_answers),distinct_prepaid_original_values=len(prepaid),
                prepaid_raw_body_bytes=sum(len(d.raw[p]) for p in prepaid))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("geometry","slot","sabre","go"))
    a=p.parse_args().action
    out=geometries() if a=="geometry" else slot_checks() if a=="slot" else signed(a)
    print(json.dumps(out,sort_keys=True))
