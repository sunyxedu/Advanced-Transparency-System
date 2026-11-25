"""Test disjoint genuine gate charges, cache reuse lifetimes and old query incidences under original approved Go WASM."""

from argparse import ArgumentParser
from base64 import b64decode
from collections import Counter
from hashlib import sha256
from pathlib import Path
from random import Random
import json
import subprocess

from backward_radix_literal_bands import Gates,candidate,partition,reverse,schedule
from backward_radix_service import Archive,read_window
import backward_radix_rows as rd
from check_ct_certified_service import policy
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
from laminar_rank_log import frontier,hashes
from native_signed_archive import PREFIX
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency
from vindex_history import verify_raw_records


AREA=Path('tmp/backward-radix-literal-bands-2026-11-25').resolve()


def original(h,issuer,dest):
    m=1<<h
    names=[None]+[PREFIX+format(i,f'0{h+1}b').encode() for i in range(1,2*m)]
    sequence=[*range(1,2*m),*[m+reverse(t%m,h) for t in range(3*m)]]
    visits=Counter();jobs=[]
    for v in sequence:
        jobs.append(dict(Name=names[v].decode(),Version=visits[v]));visits[v]+=1
    issued=json.loads(subprocess.check_output([issuer],input=json.dumps(dict(Items=jobs)).encode()))
    raw=[b64decode(v,validate=True) for v in issued['Rows']];note=b64decode(issued['Note'],validate=True)
    (dest/'public.key').write_text(issued['Public']);(dest/'signed.note').write_bytes(note)
    authenticated=json.loads(subprocess.check_output([issuer,'verify',dest/'public.key'],input=note))
    tree=Directory(TreeHash,True)
    for row in raw:tree.append_leaf(TreeHash.leaf(row))
    require(authenticated['Origin']=='local.example/synthetic-sumdb-input' and authenticated['Size']==len(raw)==5*m-1
            and b64decode(authenticated['Hash'],validate=True)==tree.root(),'local original test signature or rows disagree')
    _,trust,_,wasm,driver,_=config('go')
    true=[]
    with policy(driver,wasm,trust.policy) as project:
        for p in range(0,len(raw),128):true.extend(project(raw[p:p+128]))
    require(all(tuple(group)==(names[id_],) for id_,group in zip(sequence,true,strict=True)),'approved original mapping differs')
    return names,sequence,raw,tree,dict(origin=authenticated['Origin'],signed_size=len(raw),
            raw_root=tree.root().hex(),original_payload_bytes=sum(map(len,raw)),policy_sha256=trust.policy.hex(),
            signed_note_sha256=sha256(note).hexdigest(),test_only_local_signature=True)


def run(h,issuer):
    m=1<<h;folder=AREA/str(h);folder.mkdir(parents=True,exist_ok=True)
    names,seq,raw,tree,auth=original(h,issuer,folder)
    a=Archive(1,capture=True);births=2*m-1
    a.publish(births,{names[s]:[s-1] for s in range(1,2*m)})
    start=a.writer.last.seq+1
    for i,slot in enumerate(seq[births:]):
        a.publish(births+i+1,{names[slot]:[births+i]})
        require(a.writer.last.seq==start+i and a.writer.last.slot==slot,'not a genuine single-row historic write')
    gates=Gates();bands=schedule(h);bandset={j for j,_,_ in bands}
    require(len(bands)>=2,'need at least two complete non-binary levels')
    for i in range(3*m):gates.install(a,start+i)
    columns={};uses={};cache_candidates=set();half_paths=0
    for i in range(m,2*m):
        id_=start+i
        for (u,n),v in gates.columns[id_].items():
            if any(u<=j<u+n for j in bandset):
                require(columns.setdefault(v,id_)==id_,'covered native column expression reused at another row')
        for j,z,b in bands:
            width=1<<b;spacing=1<<(h-z-b);parent=a.bank[id_-1].slot>>(z+b)
            table=gates.tables[id_,j];refs=gates.refs[id_][1][j]
            own=rd.digit(a.bank[id_-1].slot,z,b)
            other=0 if own>=width//2 else width//2
            child=other+(i% (width//2))
            labels=[a.bank[p-1].root if p else rd.ZERO for p in refs]
            half=labels[other:other+width//2]
            require(rd.ZERO not in half and rd.vector_path(labels,child,b'RdTab001')[:b-1]
                    ==rd.vector_path(half,child-other,b'RdTab001'),'wrong original unmasked opposite-half point frontier')
            half_paths+=1
            for (u,n),v in table.items():
                if not any(refs[c] and refs[c+1] for c in range(u,u+n,2)):continue
                stamp=i//spacing;key=(j,parent,u,n)
                if v in uses:
                    prior,min_t,max_t=uses[v];require(prior==key,'same cached regular subtree in different native sites')
                    first,last=min(min_t,stamp),max(max_t,stamp)
                else:first=last=stamp
                require(last-first+1<=2*width//n+1,'cached table expression exceeded its genuine local update lifetime')
                uses[v]=(key,first,last);cache_candidates.add(v)
    # Each actual point proof traces precisely each latest-candidate mismatch.
    counts=Counter();old_checks=0;signed_prefixes=set()
    rng=Random(20261125+h)
    kept=[set(),set(rng.sample(sorted(cache_candidates),min(m,len(cache_candidates)))),
          set(rng.sample(sorted(columns),min(m,len(columns))))]
    kept.append(kept[1]|kept[2])
    row_scoped=set()
    for i in range(m,2*m):
        row=start+i
        partial=[(sum(lo<=j<lo+span for j in bandset),value) for (lo,span),value in gates.columns[row].items()
                 if 0<sum(lo<=j<lo+span for j in bandset)<len(bands)]
        if partial:
            row_scoped.add(min(partial,key=lambda p:abs(2*p[0]-len(bands)))[1])
    kept.append(row_scoped)
    for cache in kept:cache.update(gates.refs[id_][-1] for id_ in gates.refs) # true full-column roots are free.
    stats=[Counter() for _ in kept];sampled=0
    for t in range(m,3*m):
        for index in range(m):
            slot=m+index
            active={j:v for band in bands if (v:=candidate(t,index,h,band)) is not None for j in [band[0]]}
            for j,row in active.items():
                if m<=row<2*m:counts[row,j]+=1
            if not ((t-m)%max(1,m//12)==0 and index%max(1,m//17)==0):continue
            needs,visited=gates.required(a,start+t,slot)
            require({j:seq-start for j,seq in visited.items() if j in bandset}==active,'original reference proof follows other old rows')
            for zones,result in zip(kept,stats,strict=True):
                charged=gates.certificate(a,visited,bands,zones)
                fresh=gates.fresh(needs,zones)
                require(charged<=fresh,'actual forward evaluation saved a supposedly unpaid gate')
                result.update(charged=len(charged),fresh=len(fresh))
            sampled+=1
            if not (t+index)%19:
                epoch=t+2;n=births+t+1
                witness=a.window(epoch,names[slot],0,n,True)
                ps=read_window(a.cuts[epoch],a.bank[a.cuts[epoch]-1].root,n,names[slot],0,n,True,1,witness)
                require(ps==(births+t-(t-reverse(index,h))%m,),'wrong latest real record')
                if n not in signed_prefixes:
                    verify_consistency(n,tree.count,tree.at(n).root,tree.root(),tuple(consistency_path(tree.at(tree.count),n)))
                    signed_prefixes.add(n)
                verify_raw_records(n,tree.at(n).root,ps,tuple(raw[p] for p in ps),hashes(frontier(tree.at(n),list(ps))))
                old_checks+=1
    for i in range(m,2*m):
        for j,z,b in bands:
            require(counts[i,j]==m-(m>>b),'row-level exposure probability differs from exact count')
    info=dict(height=h,active_slots=m,legal_original=auth,actual_emitted_rows=len(a.bank),outer_cut_count=len(a.cuts)-1,
              full_steady_candidate_sample_space=2*m*m,distinct_qualified_row_levels=len(counts),
              bands=bands,unique_covered_column_labels=len(columns),unique_regular_table_subtrees=len(uses),
              actual_native_routes_compared=sampled,complete_signed_prefix_latest_checks=old_checks,
              independent_original_consistency_paths=len(signed_prefixes),
              actual_unmasked_opposite_half_projections=half_paths,
              extra_column_roots_free=True,cache_rows=[dict(retained_including_granted_full_columns=len(s),**v)
                  for s,v in zip(kept,stats,strict=True)])
    (folder/'checked.json').write_text(json.dumps(info,indent=2)+'\n')
    print(h,old_checks,sampled,len(uses),[(z['charged'],z['fresh']) for z in stats],flush=True)


if __name__=='__main__':
    args=ArgumentParser(description=__doc__)
    args.add_argument('--height',type=int,default=7,choices=range(6,10));args.add_argument('--issuer',type=Path,
            default=Path('tmp/native-signed-orbit-2026-11-24/64/build/raw-issuer'))
    a=args.parse_args()
    if not a.issuer.is_file():
        from check_signed_native_hard import tools
        a.issuer=tools(AREA/'issuer-build')[1]
    run(a.height,a.issuer.resolve())
