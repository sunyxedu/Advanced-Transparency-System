"""Per-key coordinate and original opaque-slot update certificates at a simultaneous native carry."""

import argparse
import json
from pathlib import Path

import authenticated_slot_kernel as slot
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from rank_page_cover import Directory
from rank_envelope_batch import _raw_packet,_read_raw
import nested_postings as hist
import run_position_step as run


def family(d,height):
    assert d>0 and d&(d-1)==0
    old_slots=[slot.EMPTY]*d
    old_runs=[None]*d
    slot_store,run_store={},{}
    results=[]
    for t in range(1,2**height+1):
        oa=slot.Access(archive=slot_store)
        ra=run.Access(archive=run_store)
        for i in range(d):
            pos=(t-1)*d+i
            leaf=TreeHash.leaf(pos.to_bytes(8,'big')+i.to_bytes(4,'big'))
            group=hist.atom(pos,leaf)
            old=old_slots[i]
            old_slots[i]=slot.append(old,group,oa)
            if old_runs[i]:run.head(old_runs[i],ra)
            old_runs[i]=run.append(old_runs[i],pos,pos,ra)
            head=run.head(old_runs[i],ra)
            assert head.count==t and head.last==pos+1
        slot_bytes=len(oa.finish())
        oa.store()
        run_bytes=len(ra.finish())
        if t&(t-1)==0:
            h=t.bit_length()-1
            assert oa.pops==d*h and slot_bytes>=121*d*h
            assert ra.reads<=3*d and run_bytes==145*ra.reads
            if d==1:assert run_bytes==0
            results.append(dict(d=d,epoch=t,h=h,raw_nodes_at_boundary=h,
                full_original_group_list_bytes=73*d,
                joint_patricia_cut_bytes=81*d+2*(d-1) if h else 1,
                catalogue_peak_bytes=32*h,slot_frontier_pops=oa.pops,slot_old_cell_bytes=slot_bytes,
                run_old_cell_bytes=run_bytes,run_old_cell_reads=ra.reads,
                run_old_live_header_bytes=40*d if h else 0,slot_old_live_header_bytes=144*d if h else 0))
    return results


def spread(h,b):
    n,answers=2**h,2**b
    step_size=n//answers
    tree=Directory(TreeHash,True)
    leaves={}
    group=hist.Group()
    for p in range(n):
        raw=TreeHash.leaf(p.to_bytes(8,'big'))
        tree.append_leaf(raw)
        if p%step_size==0:
            group.append(hist.Node.single(p,raw))
            leaves[p]=raw
    selected=sorted(leaves)
    root=group.root()
    # Every returned original value binds at its posting atom. The full chronological subtree needs no opaque siblings.
    rebuilt=hist.Group()
    for p in selected:rebuilt.append(hist.Node.single(p,leaves[p]))
    assert rebuilt.root().ref==root.ref
    wire=bytearray()
    _raw_packet(tree.at(n),(),selected,{n:tree.root()},wire)
    assert len(wire)==32*answers*(h-b)
    r=Reader(bytes(wire))
    _read_raw(n,(),selected,{n:tree.root()},leaves,r)
    r.done()
    return dict(raw_size=n,requested_values=answers,raw_sibling_hashes=len(wire)//32,
                whole_payload_bound_posting_sibling_hashes=0)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--height',type=int,default=10)
    a=p.parse_args()
    out={d:family(d,a.height) for d in (1,4,16)}
    area=Path('tmp/run-source-control-2026-11-22')
    area.mkdir(parents=True,exist_ok=True)
    (area/'carry-family.json').write_text(json.dumps(out,indent=2)+'\n')
    patterns=[spread(12,b) for b in (0,2,4,8,12)]
    (area/'sparse-payload-family.json').write_text(json.dumps(patterns,indent=2)+'\n')
    print([v[-1] for v in out.values()],patterns)
