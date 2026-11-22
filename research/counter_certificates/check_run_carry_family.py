"""Per-key coordinate and original opaque-slot update certificates at a simultaneous native carry."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import authenticated_slot_kernel as slot
from ct_cold_disclosure import TreeHash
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


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--height',type=int,default=10)
    a=p.parse_args()
    out={d:family(d,a.height) for d in (1,4,16)}
    area=Path('tmp/run-source-control-2026-11-22')
    area.mkdir(parents=True,exist_ok=True)
    (area/'carry-family.json').write_text(json.dumps(out,indent=2)+'\n')
    print([v[-1] for v in out.values()])
