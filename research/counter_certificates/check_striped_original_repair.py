"""Measure column-striped GF16 erasure repair on unchanged historical raw data and native issuer answers."""

import argparse
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
from random import Random

from check_extended_source_queries import questions
from check_public_repair_service import family
from check_shared_native_histories import obtain
from check_shared_window_service import wanted
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import licensed_record_projection as licensed
from licensed_projection_receiver import get_journal
from packed_digit_runs import require
from public_repair_service import authorize_recovered, unwire, wire
import repair_payload_partition as partitions
import shared_window_genesis as genesis
import striped_erasure16 as code
from universal_row_repair import decode_names, encode_names


def digest(v):
    return sha256(v).hexdigest()


def fixtures():
    rng=Random(0xa98c)
    verify=0
    for n in (0,1,5,9,24):
        rows=[rng.randbytes(rng.randrange(27)) for _ in range(n)]
        if rows: rows[0]=b''
        possible=[h for k in range(min(4,n)+1) for h in combinations(range(n),k)]
        if len(possible)>125:
            possible=rng.sample(possible,125)
        lengths=list(map(len,rows))
        widths=code.common(lengths,possible)
        assert sum(widths)==partitions.stripe_words(partitions.profiles(list(map(code.extent,lengths)),possible))
        shared=code.variable_sheet(rows,widths)
        for lost in possible:
            local=[None if i in lost else r for i,r in enumerate(rows)]
            assert code.variable_restore(local,shared)==rows
            verify+=1
    long=[b'', b'\1'*65537, b'\0\1'*41]
    lost=[1]
    sheet=code.variable_sheet(long,[code.extent(len(long[1]))])
    assert sheet[0]==2 and code.variable_restore([long[0],None,long[2]],sheet)==long
    try:
        code.variable_restore([long[0],None,long[2]],[sheet[0],sheet[1],[sheet[2][0][:-2]]])
    except ValueError:
        pass
    else:
        raise AssertionError('truncated erasure data')
    return verify+1


def assemble(rows, widths, hashes, raw_budget):
    parity=code.columns(hashes,[16]*raw_budget) if raw_budget else []
    return caps.encode([b'RS16col1',len(rows),code.variable_sheet(rows,widths),parity])


def extract(sheet,widths,raw_count):
    tag,n,(limbs,lengths,data),raw=caps.decode(sheet)
    width=len(widths)
    return caps.encode([tag,n,[limbs,lengths[:width],[v[:2*c] for v,c in zip(data,widths)]],raw[:raw_count]])


def authorize(s,mode,journal,requests,bodies,guesses,holes,message):
    tag,role_mode,role,cert,signal,dates,packet=unwire(message)
    require(tag==b'HRpull01' and role_mode==mode and role=='ordinary','incorrect GF16 service message')
    sheet_tag,n,variable,raw=caps.decode(packet)
    require(sheet_tag==b'RS16col1' and n==dates[-1] and len(guesses)==n,'incorrect repair sheet')
    if mode=='raw':
        require(not cert and not raw,'wrong raw-only authority')
        repaired=code.variable_restore([bodies.get(i) for i in range(n)],variable)
        evidence=genesis.TAG+b'\1'+caps.encode([signal,genesis.record_tape(repaired,1),None])
        answer,stats=genesis.read(s.trust,role,dates,requests,evidence,s.reader,s.wasm,s.notes,transport_batch=256)
        return answer,repaired,stats
    require(cert==s.receipts[role].read_bytes(),'different genuinely verified issuer')
    names=code.variable_restore([None if i in holes else encode_names(v) for i,v in enumerate(guesses)],variable)
    known=[TreeHash.leaf(bodies[i]) if i in bodies else None for i in range(n)]
    pins,_,_=genesis.public_request(dates,requests)
    if 1 in pins and known[0] is None:known[0]=pins[1]
    restored=code.restore(known,[32]*n,raw)
    labels=[decode_names(v) for v in names]
    answer,stats=authorize_recovered(role,s.trust,role,journal,signal,dates,requests,bodies,labels,restored,s.notes)
    return answer,names,stats


def run(case,end,dest,prior):
    role='ordinary'
    s=obtain(case,end)
    req=questions(s,role,False)
    base=licensed.Workload(s,req)
    expected=wanted(s,req)
    n=len(s.raw)
    holes=family(n,base.output)
    predictions=[]; caches=[]
    cert=s.receipts[role].read_bytes()
    journal=get_journal(case,role,role,cert)
    raw_hashes=[TreeHash.leaf(v) for v in s.raw]
    labels=[encode_names(v) for v in s.labels]
    raw_holes=[sorted(h-({0} if 1 in base.pins else set())) for h in holes]
    for h in holes:
        bodies={i:v for i,v in enumerate(s.raw) if i not in h}
        predicted=licensed.predictions(s.reader,s.wasm,s.trust.policy,sorted(bodies),bodies,True)
        guess=[predicted.get(i,set()) for i in range(n)]
        assert all(encode_names(guess[i])==labels[i] for i in bodies)
        predictions.append(guess); caches.append(bodies)
    saved=dest/case
    saved.mkdir(parents=True,exist_ok=True)
    reports={}
    for mode,rows in [('raw',list(s.raw)),('semantic',labels)]:
        lengths=list(map(len,rows))
        max_erasures=max(map(len,holes))
        observed=code.common(lengths,holes)
        rectangular=(max(observed,default=0),)*max_erasures
        blind=code.declared(lengths,max_erasures)
        profiles=partitions.profiles(list(map(code.extent,lengths)),holes)
        assert sum(observed)==partitions.stripe_words(profiles)
        actual_raw=max(map(len,raw_holes)) if mode=='semantic' else 0
        native_cert=cert if mode=='semantic' else b''
        def envelope(data):
            return wire([b'HRpull01',mode,role,native_cert,base.evidence,base.ends,data])
        context=wire([b'HRctx001',mode,role,native_cert,base.evidence,base.ends])
        moment=(prior/(case+str(n))/role/(mode+'.public')).read_bytes()
        moment_packet=unwire(moment)
        assert moment_packet[:6]==[b'HRpull01',mode,role,native_cert,base.evidence,base.ends]
        moment_report=dict(sheet_bytes=len(moment_packet[-1]),complete_compressed_bytes=len(moment),
                           independently_compressed_repair_bytes=len(wire(moment_packet[-1])))
        result={}
        for layout,widths in [('observed_stripes',observed),('fixed_rectangle',rectangular),('any_two',blind)]:
            sheet=assemble(rows,widths,raw_hashes,actual_raw)
            message=envelope(sheet)
            (saved/(mode+'-'+layout+'.sheet')).write_bytes(sheet)
            (saved/(mode+'-'+layout+'.public')).write_bytes(message)
            remote=(saved/(mode+'-'+layout+'.public')).read_bytes()
            counts=[];private=[]
            for i,(h,cache,guess) in enumerate(zip(holes,caches,predictions,strict=True)):
                answer,restored,_=authorize(s,mode,journal,req,cache,guess,h,remote)
                assert list(answer)==list(expected) and restored==rows
                local_width=tuple(sorted((code.extent(lengths[p]) for p in h),reverse=True))
                personal=extract(sheet,local_width,len(raw_holes[i]) if mode=='semantic' else 0)
                answer,restored,_=authorize(s,mode,journal,req,cache,guess,h,envelope(personal))
                assert list(answer)==list(expected) and restored==rows
                counts.append(list(local_width));private.append(len(personal))
            result[layout]=dict(widths=widths,encoded_payload_symbol_bytes=2*sum(widths),
                    length_symbol_bytes=2*code.length_size(rows)*len(widths),
                    raw_hash_symbol_bytes=32*actual_raw,shared_sheet_bytes=len(sheet),
                    complete_compressed_bytes=len(message),independently_compressed_repair_bytes=len(wire(sheet)),
                    context_plus_separate_repair_bytes=len(context)+len(wire(sheet)),personal_widths=counts,
                    personal_sheet_bytes=private,public_sha256=digest(message))
        reports[mode]=dict(actual_flat_moment=moment_report,already_compressed_context_bytes=len(context),
                          two_byte_flat_information_words=partitions.flat_words(profiles),
                          source_payload_bytes=sum(lengths),source_words=sum(map(code.extent,lengths)),layouts=result)
    return dict(case=case,raw_records=n,signed_size=s.sources[role][2],source_receipt_sha256=digest(cert),
                requests=len(req),recipients=len(holes),lost=[sorted(h) for h in holes],
                raw_hash_holes=raw_holes,kept_semantic_substitutions=0,answers_sha256=digest(caps.encode(expected)),
                report=reports)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',nargs='?',choices=('go','sabre'))
    parser.add_argument('--folder',type=Path,default=Path('tmp/striped-original-repair-2026-11-22'))
    parser.add_argument('--prior',type=Path,default=Path('tmp/public-repair-sheets-2026-11-22'))
    args=parser.parse_args()
    if not args.case:
        print(json.dumps(dict(finite_recoveries=fixtures())))
    else:
        data=run(args.case,144 if args.case=='go' else 464,args.folder,args.prior)
        (args.folder/args.case/'verified.json').write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')
        for name,v in data['report'].items():
            print(name,v['actual_flat_moment'],[(k,x['shared_sheet_bytes'],x['complete_compressed_bytes'])
                 for k,x in v['layouts'].items()])
