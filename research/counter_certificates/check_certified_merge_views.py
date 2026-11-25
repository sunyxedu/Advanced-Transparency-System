"""Cold merged-position windows from approved stateful source receipts and only old BH native rows."""

from collections import Counter
from copy import deepcopy
from pathlib import Path
import json
import subprocess
import sys
from tempfile import TemporaryDirectory

from certified_merge_views import complete, geometry, guard_ranks, produce, receive, refutation
from authenticated_merge_ranks import Merge, Sequence
from ct_cold_disclosure import TreeHash
from check_authenticated_merge_service import bill
from check_extension_crossover import brotli_bytes
import check_extended_source_queries as original_queries
from check_online_slot_dictionary import infrastructure
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from external_prefix_caps import decode,encode
import flat_sorted_source as flat
from original_extension_indexes import build_case
from packed_digit_runs import require
from snapshot_hash_archive import Archive
import shared_window_genesis as genesis
import shared_window_genesis_head as head_link


BASE=Path('tmp').resolve()
SOURCE=BASE/'flat-sorted-source-2026-11-22'
OUT=BASE/'authenticated-merge-ranks-2026-11-25'
TAG=b'BHmerge1'
BAD=b'BHbad001'


def original_cut(approved,expected,attachment):
    epoch,size,raw,old,_,_=expected
    wire,path,prior=attachment
    cut,mapping=flat._linked_cut(approved,wire,path,prior)
    require((cut.epoch,cut.size,cut.raw,mapping)==(epoch,size,raw,old),'different original application cutoff')
    return cut


def detached(case,kind,expected,packet):
    tag,receipt,journal,signed,attachment,payload=packet
    require(tag in (TAG,BAD),'wrong merged-source protocol')
    _,trust,previous,host,notes=infrastructure(case,kind,BASE)
    image=(SOURCE/'approved/flat_sorted_source.id').read_text().strip()
    with TemporaryDirectory() as folder:
        path=Path(folder)/'r'
        path.write_bytes(receipt)
        approved=flat.cold(kind,trust,image,path,previous,journal,signed,host,notes)
    cut=original_cut(approved,expected,attachment)
    if tag==BAD:
        kind,rank,n,root=expected[5]
        require(kind=='bad','unregistered parent challenge')
        return refutation(cut,expected[4],(n,root),rank,payload)
    return receive(cut,expected[4],expected[5],payload)


def independent_process(case,kind,expected,wire):
    with TemporaryDirectory() as folder:
        question=Path(folder)/'public'
        question.write_bytes(encode(expected))
        cmd=[sys.executable,Path(__file__).resolve(),'--read',case,kind,question]
        response=subprocess.run(cmd,input=wire,capture_output=True,check=True)
    return decode(response.stdout)


def check(case,end):
    data=build_case(case,end)
    store=Archive(stride=2,top_level=3)
    material=flat.Material(data,store)
    receipt=(SOURCE/(case+str(end))/'receipt')
    proof_bytes=receipt.read_bytes()
    image=(SOURCE/'approved/flat_sorted_source.id').read_text().strip()
    journal=verified_journal(data.host,image,receipt)
    chosen=[next(i for i,h in enumerate(material.cuts) if h.size==128),len(material.cuts)-1]
    calendar=[h.size for h in material.cuts[1:]]
    external,_=signed_link(data.trust.origin,data.signature,material.cuts[-1],data.notes)
    raw_packets={}
    for e in chosen:
        size=material.cuts[e].size
        link=head_link.prove(data.trust.origin,data.signature,data.tree,size,data.notes)
        baseline,_=genesis.pack(link,data.raw[:size],None)
        brotli=min((b'GRB'+bytes([layout])+brotli_bytes(encode([link,genesis.record_tape(data.raw[:size],layout),None]),
                    compress=True) for layout in range(3)),key=len)
        canonical=genesis.TAG+brotli[3:4]+brotli_bytes(brotli[4:],compress=False)
        require(genesis.unpack(baseline,size)==genesis.unpack(canonical,size),'incorrect raw replay control')
        raw_packets[e]=baseline,min(len(baseline),len(brotli))
    roles=[]
    checked=negative=process=bad_process=0
    for kind in ('ordinary','grouped'):
        prior=verified_journal(data.host,data.images[kind],data.receipts[kind])
        approved=flat.bind(kind,data.trust,data.images[kind],prior,journal,data.signature,data.notes)
        for e in chosen:
            cut=material.cuts[e]
            old=(data.views[kind][e].mapping if kind=='ordinary' else data.views[kind][e].root)
            native=(data.ordinary.issuance(e) if kind=='ordinary' else data.grouped.issued(e))
            attach=[*material.opening(e),native]
            snapshot=store.snapshot(e)
            counts=Counter(k for row in data.labels[:cut.size] for k in set(row))
            names=sorted([*sorted(counts,key=lambda k:(-counts[k],k))[:3],b'!!absent-merge-ranked!!'])
            require(len(names)==len(set(names)) and names,'bad registered query names')
            rows=sorted((p,s,i) for s,k in enumerate(names) for i,p in enumerate(
                p for p,ks in enumerate(data.labels[:cut.size]) if k in ks))
            require(rows,'no true source occurrences')
            qs=[[e,cut.size,cut.raw,name,0,cut.size,False,old] for name in names]
            truth=tuple(tuple((p,data.raw[p]) for p,s,_ in rows if s==j) for j in range(len(names)))
            verified,raw_work=genesis.read(data.trust,kind,calendar,qs,raw_packets[e][0],
                                          data.reader,data.wasm,data.notes,transport_batch=256)
            require(tuple(verified)==truth and raw_work['external_signed_size']==external,
                    'raw genesis replay does not reproduce the protected native source')
            native_control=original_queries.checked(data,kind,qs,original_queries.native(data,kind,qs),truth)
            total=len(rows)
            for empty in (['rank',total,total],['latest',cut.size,cut.size],['key',0,0]):
                empty_wire,no_rows=produce(snapshot,names,empty,data.raw)
                require(not no_rows and receive(cut,names,empty,decode(encode(empty_wire)))==[],
                        'vacuous historic source query failed')
            queries=[['rank',total//2,total//2+1],['rank',0,min(total,4)],
                     ['key',cut.size//2,min(cut.size,cut.size//2+8)],['latest',0,cut.size]]
            measures=[]
            for n,query in enumerate(queries):
                expected=[e,cut.size,cut.raw,old,names,query]
                bound=original_cut(approved,expected,attach)
                payload,honest=produce(snapshot,names,query,data.raw)
                actual=receive(bound,names,query,decode(encode(payload)))
                q,lo,hi=query
                wanted=rows[lo:hi] if q=='rank' else [v for v in rows if lo<=v[0]<hi]
                if q=='latest':
                    wanted=wanted[-1:]
                require(actual==honest==wanted,'different approved stateful raw semantics')
                full=[TAG,proof_bytes,prior,data.signature,attach,payload]
                packet=encode(full)
                full_parts=[(0,v-u) for u,v in payload[0]]
                full_ranks=geometry(cut,names,payload[0],full_parts)
                broad_payload=[payload[0],snapshot._cut(full_ranks),payload[-1]]
                require(complete(bound,names,query,broad_payload)==actual,'complete same-root control answered differently')
                full_control=bill([*full[:-1],broad_payload])
                if n==0:
                    # No raw corpus, directory publisher, or actual source openings
                    # are inputs to this independent receiving process.
                    require(independent_process(case,kind,expected,packet)==[list(v) for v in wanted],
                            'isolated source reader disagreed')
                    process+=1
                    tampered=deepcopy(payload)
                    if wanted:
                        tampered[-1][0]=tampered[-1][0]+b'!'
                        try:
                            receive(bound,names,query,tampered)
                        except ValueError:
                            negative+=1
                        else:
                            raise ValueError('altered original raw bytes accepted')
                    changed=deepcopy(payload)
                    index=next(i for i,(u,v) in enumerate(changed[0]) if v>u)
                    u,v=changed[0][index]
                    changed[0][index]=[u,v-1]
                    try:
                        receive(bound,names,query,changed)
                    except ValueError:
                        negative+=1
                    else:
                        raise ValueError('truncated certified key run accepted')
                    arrays=[Sequence(p.to_bytes(8,'big')+TreeHash.leaf(data.raw[p])
                                     for p,t,_ in rows if t==s) for s in range(len(names))]
                    merge=Merge(arrays,key=lambda row:row[:8]); truth=merge.materialize()
                    forged=list(truth.rows)
                    badrank=query[1]
                    forged[badrank]=forged[badrank][:-1]+bytes([forged[badrank][-1]^1])
                    invalid=Sequence(forged)
                    entry,side,witnesses=merge.refute(invalid,badrank)
                    guards=[[s,*payload[0][s],i] for s,i,_ in witnesses]
                    frontier=snapshot._cut(guard_ranks(bound,guards))
                    bad_proof=[entry,side,guards,frontier]
                    require(refutation(bound,names,invalid.pin,badrank,bad_proof),'source-authorized fault was missed')
                    try:
                        refutation(bound,names,truth.pin,badrank,bad_proof)
                    except ValueError:
                        negative+=1
                    else:
                        raise ValueError('correct materialization was falsely refuted')
                    public_bad=[*expected[:-1],['bad',badrank,*invalid.pin]]
                    bad_wire=[BAD,*full[1:-1],bad_proof]
                    require(independent_process(case,kind,public_bad,encode(bad_wire)) is True,
                            'independent source-bound refutation failed')
                    bad_process+=1
                    fault=dict(parent=invalid.pin[1].hex(),children=len(guards),evidence=bill(bad_proof),
                               full_cold=bill(bad_wire),native_tokens=len(frontier))
                checked+=1
                measures.append(dict(request=query,occurrences=len(wanted),raw_bytes=sum(map(len,payload[-1])),
                                     original_bplus_tokens=len(payload[2]),evidence=bill(payload),full_cold=bill(full),
                                     request_and_cold_with_pins=bill([expected,full]),
                                     all_selected_postings_cold=full_control))
            roles.append(dict(kind=kind,epoch=e,cut=cut.size,original_occurrences=cut.count,
                              source_rows_in_union=total,queries=measures,altered_parent_fault=fault,
                              original_raw_bodies_without_authority=bill(list(data.raw[:cut.size])),
                              full_checked_raw_replay_bytes=raw_packets[e][1],
                              full_native_existing_return_api_bytes=native_control['response_bytes']))
    result=dict(case=case,cut=end,external_signed_size=external,roles=roles,
                receipt_bytes=len(proof_bytes),approved_image=image,checked=checked,rejected=negative,
                separate_process_validations=process,detached_parent_refutations=bad_process)
    OUT.mkdir(parents=True,exist_ok=True)
    (OUT/f'certified-{case}{end}.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,end,checked,negative,process,bad_process,flush=True)


if __name__=='__main__':
    if len(sys.argv)==5 and sys.argv[1]=='--read':
        expected=decode(Path(sys.argv[4]).read_bytes())
        sys.stdout.buffer.write(encode(detached(sys.argv[2],sys.argv[3],expected,decode(sys.stdin.buffer.read()))))
    else:
        for case in sys.argv[1:] or ('go','sabre'):
            check(case,{'go':144,'sabre':464}[case])
