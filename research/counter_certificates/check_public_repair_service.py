"""Deliver identical historical repair sheets to different partial replicas of the same signed log."""

import argparse,json
from hashlib import sha256
from pathlib import Path
from random import Random

import zstandard

from check_extended_source_queries import questions
from check_shared_native_histories import obtain
from check_shared_window_service import wanted
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import licensed_record_projection as licensed
from licensed_projection_receiver import get_journal
from packed_digit_runs import require
from prefix_moment_archive import ROOT
from public_repair_service import sheet_wire,original_replay,source_projection
from shared_window_service import pack_questions
import shared_window_codec as codec
from universal_row_repair import BlobSheets,RepairStore,encode_names,symbols


def wire(obj):
    data=caps.encode(obj);comp=b'RZ1'+zstandard.ZstdCompressor(level=12).compress(data)
    return min(b'RC1'+data,comp,key=len)


def unwire(v):
    require(v[:3] in (b'RZ1',b'RC1'),'unknown public packet')
    data=zstandard.ZstdDecompressor().decompress(v[3:],max_output_size=1<<30,allow_extra_data=False) if v[:3]==b'RZ1' else v[3:]
    return caps.decode(data)


def family(n,output):
    ids=[i for i in range(n) if i not in output]
    Random(9162+n).shuffle(ids)
    require(len(ids)>=24,'the common comparison needs 24 disjoint unavailable records')
    return [set(ids[i:i+2]) for i in range(0,24,2)]


def run(case,end,role,root):
    s=obtain(case,end);q=questions(s,role,False);base=licensed.Workload(s,q);n=base.size
    good=wanted(s,q);leases=family(n,base.output)
    policies=[set(ks) for ks in s.labels];hashes=[TreeHash.leaf(v) for v in s.raw]
    gt=[encode_names(row) for row in policies]
    dates=base.ends
    partial=[{i:v for i,v in enumerate(s.raw) if i not in lost} for lost in leases]
    estimates=[]
    for bodies in partial:
        p=licensed.predictions(s.reader,s.wasm,s.trust.policy,sorted(bodies),bodies,True)
        estimates.append([p.get(i,set()) for i in range(n)])
    errors=[{i for i in range(n) if i not in lost and guess[i]!=policies[i]} for guess,lost in zip(estimates,leases,strict=True)]
    radius=max(map(len,errors));label_counts=[];body_counts=[]
    for missed,other in zip(leases,errors,strict=True):
        label_counts.append(sum(len(symbols(gt[i])) for i in missed|other))
        body_counts.append(sum(len(symbols(s.raw[i])) for i in missed))
    limit=max(*label_counts,*body_counts,2+2*radius,5)
    raw=BlobSheets(limit);store=RepairStore(limit)
    raw.add(s.raw);store.append(hashes,policies)
    raw_sheet=sheet_wire(n,raw.sheet(n,location=2,lanes=1,payload=max(body_counts)))
    sem_sheet=sheet_wire(n,store.publish(n,erasures=2,errors=radius,lanes=1,payload=max(label_counts),raw=2))
    d=root/(case+str(end))/role;d.mkdir(parents=True,exist_ok=True)
    cert=s.receipts[role].read_bytes()
    journal=get_journal(case,role,role,cert)
    req=codec.encode(pack_questions(q))[0]
    (d/'request').write_bytes(req);(d/'calendar').write_bytes(caps.encode(dates))
    (d/'expected').write_bytes(caps.encode([sha256(caps.encode(v)).digest() for v in good]))
    outputs={}
    for mode,sheet in (('raw',raw_sheet),('semantic',sem_sheet)):
        role_cert=cert if mode=='semantic' else b''
        data=[b'HRpull01',mode,role,role_cert,base.evidence,dates,sheet]
        message=wire(data);(d/(mode+'.public')).write_bytes(message)
        # Price the verified issuer separately: opaque repair words do not license an original mapper.
        context=wire([b'HRctx001',mode,role,role_cert,base.evidence,dates]);(d/(mode+'.context')).write_bytes(context)
        validations=[]
        for c,(lost,bodies,guess) in enumerate(zip(leases,partial,estimates,strict=True)):
            cache=caps.encode([b'HRcache1',n,licensed.encode_positions(n,bodies),[bodies[i] for i in sorted(bodies)]])
            (d/(str(c)+'.cache')).write_bytes(cache)
            if mode=='raw':
                answer,stats=original_replay(role,s.trust,base.evidence,dates,q,[bodies.get(i,b'') for i in range(n)],
                                            lost,0,sheet,s.reader,s.wasm,s.notes)
            else:
                answer,stats=source_projection(role,s.trust,role,journal,base.evidence,dates,q,bodies,guess,lost,radius,sheet,s.notes)
            assert list(answer)==list(good)
            validations.append(dict(holes=sorted(lost),unknown_semantic_errors=len(errors[c]),payload_words=stats['payload_words'],
                original_retained_body_bytes=sum(len(v) for v in bodies.values()),cache_file_bytes=len(cache),
                checked_old_raw=len(base.pins),response_digest=sha256(caps.encode(answer)).hexdigest()))
        outputs[mode]=dict(public_bytes=len(message),context_bytes=len(context),sheet_object_bytes=len(sheet),
                           receivers=validations,public_sha256=sha256(message).hexdigest())
    union=set().union(*leases)
    union_sem=set().union(*leases,*errors)
    # Grant the direct controls an omniscient sender with receiver-specific cache contents.
    raw_targets=[wire([sorted(l),[s.raw[i] for i in sorted(l)]]) for l in leases]
    raw_union=wire([sorted(union),[s.raw[i] for i in sorted(union)]])
    sem_targets=[]
    for c,l in enumerate(leases):
        ids=sorted(l|errors[c])
        raw_holes=sorted(l-({0} if 1 in base.pins else set()))
        sem_targets.append(wire([ids,[gt[i] for i in ids],raw_holes,[hashes[i] for i in raw_holes]]))
    raw_holes=sorted(union-({0} if 1 in base.pins else set()))
    sem_union=wire([sorted(union_sem),[gt[i] for i in sorted(union_sem)],raw_holes,[hashes[i] for i in raw_holes]])
    controls=dict(raw_individual=list(map(len,raw_targets)),raw_literal_union=len(raw_union),
                  semantic_individual=list(map(len,sem_targets)),semantic_literal_union=len(sem_union))
    result=dict(case=case,size=n,role=role,external_signed_size=s.sources['ordinary'][2],authority_sha256=sha256(cert).hexdigest(),
        date_count=len(dates),asks=len(q),returned=sum(map(len,good)),distinct_output=len(base.output),radius=radius,
        all_labels_words=sum(len(symbols(v)) for v in gt),all_body_words=raw.offsets[-1],limit=limit,
        declared_worst_payload=dict(raw=sum(sorted((len(symbols(v)) for v in s.raw),reverse=True)[:2]),
           semantic=sum(sorted((len(symbols(v)) for v in gt),reverse=True)[:2+radius])),
        observed_max_payload=dict(semantic=max(label_counts),raw=max(body_counts)),outputs=outputs,controls=controls)
    (d/'checked.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(case,role,[(k,z['public_bytes'],z['sheet_object_bytes']) for k,z in outputs.items()],controls)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('end',type=int)
    p.add_argument('role',choices=('ordinary','grouped'));p.add_argument('--root',type=Path,default=ROOT)
    a=p.parse_args();run(a.case,a.end,a.role,a.root)
