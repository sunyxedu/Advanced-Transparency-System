"""Audit sparse frame coordinate/label decoding and previously emitted genuine whole service packets."""

import json
from itertools import combinations
from random import Random
import tracemalloc

from check_lifetime_fused_source import current
from check_mixed_partial_frames import checked_initial_body
from check_mixed_ranked_frames import AREA,mixed_questions
from check_shared_window_service import wanted
from ct_semantic_index import varint
import mixed_bipartite_words as words
from rank_envelope_batch import Closure
import licensed_record_projection as prior
from mixed_sparse_source_rows import Coordinates,corrected
from lifetime_transpose_source import read_first
from packed_digit_runs import require
import shared_manifest_source as source


def subsets(values):
    for k in range(len(values)+1):
        yield from combinations(values,k)


def check():
    comparisons=0
    for bits in range(1<<12):
        adj=[[r for r in range(4) if bits>>(4*u+r)&1] for u in range(3)]
        left,right,matched=words.cover(adj,4)
        words.certify(adj,4,left,right,matched)
        model=Closure()
        groups=[model.node(-1) for _ in adj]
        values=[model.node(1) for _ in range(4)]
        model.arcs=[(groups[u],values[r]) for u,row in enumerate(adj) for r in row]
        _,selected=model.solve(())
        require(left=={u for u,v in enumerate(groups) if not selected[v]} and
                right=={r for r,v in enumerate(values) if selected[v]},'changed a tied native word program')
        comparisons+=1
    nchain=2049
    adj=[[u,u+1] for u in range(nchain-1)]+[[0]]
    left,right,matching=words.cover(adj,nchain)
    words.certify(adj,nchain,left,right,matching)
    require(len(matching)==nchain,'failed long augmenting path')
    checks=0
    rng=Random(725)
    ends=[2,5,8]
    q=[[0,0,b'',b'A',0,0,False,b'']]
    for chosen in subsets(range(3)):
        chosen=set(chosen)
        coords=Coordinates(ends,chosen)
        points=[p for p in range(ends[-1]) if coords.contains(p)]
        for kept in subsets(range(len(points))):
            if len(kept)==len(points):
                continue
            encoded=prior.encode_positions(len(points),set(kept))
            require(coords.retained(encoded,100)==tuple(points[i] for i in kept),'wrong retained original coordinates')
            guess={points[i]:{b'A'} for i in kept}
            truth=[{bytes([rng.randrange(65,70)])} if rng.randrange(2) else set() for _ in range(ends[-1])]
            delta=prior.patch_labels(q,ends[-1],points,guess,truth=truth)
            legacy=prior.patch_labels(q,ends[-1],set(points),guess,wire=delta)
            require(corrected(q,coords,guess,delta)=={p:v for p,v in legacy.items() if v},'wrong sparse original names')
            checks+=1
    maximum=1<<20
    n=maximum*2048
    coordinates=Coordinates([i*maximum for i in range(1,2049)],set(range(2048)))
    # All except the single retained row are ONE encoded contiguous omitted run.
    encoded=b'\1'+varint(n-1)+varint(0)+b'\0'
    tracemalloc.start()
    require(coordinates.retained(encoded,2)==(n-1,),'dense omission did not yield the last original row')
    _,peak=tracemalloc.get_traced_memory()
    tracemalloc.stop()
    require(peak<100000,'sparse decoder allocated the logical extent')
    cases=[]
    for folder in sorted(AREA.glob('*/*/partial.json')):
        result=json.loads(folder.read_bytes())
        s,parent,signed=current(result['case'],result['n'])
        E=len(s.views['ordinary'])-1
        qs=mixed_questions(s,{E} if result['cohort']=='late' else {i for i in range(1,E+1) if i%2==0})
        expected=tuple(wanted(s,qs))
        for tag in result['candidates']:
            path=folder.parent/(tag+'.cold')
            got,_=read_first(s.trust,s.host,s.notes,qs,path.read_bytes(),mapper=(s.reader,s.wasm))
            require(got==expected,'changed the existing signed CARRY packet')
        if result['case']=='sabre':
            checked_initial_body(s,source.authenticate(s.trust,parent,s.host))
        cases.append(str(folder.relative_to(AREA)))
    out=dict(exhaustive_rows=checks,all_bipartite_3x4=comparisons,long_augmentation=nchain,hypothetical_extent=n,
             decoded_rows=1,local_peak_bytes=peak,verified_cases=cases)
    (AREA/'sparse-reader.json').write_text(json.dumps(out,indent=2)+'\n')
    print(out,flush=True)


if __name__=='__main__':
    check()
