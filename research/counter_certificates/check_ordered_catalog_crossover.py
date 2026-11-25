"""Price identical genuine original windows using certified peaks, their actual bare parent and raw replay."""

from collections import Counter
from hashlib import sha256
import argparse
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter

import catalog_output_conditioned as derived
from check_extension_crossover import brotli_bytes
from check_ordered_catalog_source import AREA, prepare
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from external_prefix_caps import decode,encode
from mapper_directory_service import original_frames
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import best,cold,unpack
from ordered_catalog_receipt import digest,query_packet,verify_query
from original_extension_indexes import build_case
from packed_digit_runs import require
import shared_window_genesis as genesis
import shared_window_genesis_head as origin


def panels(data):
    end=data.dates[-1]
    prev=data.dates[-2]
    frequency=Counter(k for row in data.labels for k in set(row))
    hot=min(frequency,key=lambda k:(-frequency[k],k))
    late={k for row in data.labels[prev:] for k in row if k!=hot}
    rare=min(late,key=lambda k:(frequency[k],k))
    p=next(i for i in range(prev,end) if rare in data.labels[i])
    old=next(i for i,n in enumerate(data.dates) if n==128)
    old_counts=Counter(k for row in data.labels[:128] for k in set(row))
    old_rare=min(old_counts,key=lambda k:(old_counts[k],k))
    index=next(i for i,ks in enumerate(data.labels[:128]) if old_rare in ks)
    missing=b'!unregistered-ordered-catalog-crossover!'
    require(missing not in frequency,'absent test name is present')
    items=[('historical-single',old,old_rare,index,index+1,False),
           ('late-short-window',len(data.dates)-1,rare,max(prev,p-1),min(end,p+2),False),
           ('absence',len(data.dates)-1,missing,0,end,False),
           ('latest-real-raw',len(data.dates)-1,hot,prev,end,True),
           ('hot-all',len(data.dates)-1,hot,0,end,False)]
    out=[]
    for label,i,k,lo,hi,last in items:
        n=data.dates[i]
        positions=[j for j in range(lo,hi) if k in data.labels[j]]
        if last:
            positions=positions[-1:]
        req=[i+1,n,data.tree.at(n).root,k,lo,hi,last]
        out.append((label,req,positions))
    return out


def raw_packet(data,n):
    link=origin.prove(data.trust.origin,data.signed,data.evidence_tree,n,data.notes)
    plain,_=genesis.pack(link,data.raw[:n],None)
    b=min((b'GRB'+bytes([level])+brotli_bytes(encode([link,genesis.record_tape(data.raw[:n],level),None]),
          compress=True) for level in range(3)),key=len)
    return min(plain,b,key=len)


def confirm(case,q,packet,name,folder,want):
    wirefile=folder/(name+'.wire')
    wirefile.write_bytes(packet)
    queryfile=folder/'query'
    if queryfile.exists():
        require(queryfile.read_bytes()==encode(q),'changed public cohort')
    else:
        queryfile.write_bytes(encode(q))
    t=perf_counter()
    child=subprocess.run([sys.executable,Path(__file__).resolve(),'--read',case,queryfile],
                         input=packet,capture_output=True)
    require(child.returncode==0,'detached custody failure for '+name+': '+child.stderr.decode(errors='replace')[-800:])
    got=decode(child.stdout)
    require(got==want,'old signed receipt gave different original query answers')
    return dict(bytes=len(packet),round_trip_bytes=len(packet)+len(encode(q)),
                sha256=sha256(packet).hexdigest(),isolated_check_seconds=perf_counter()-t,
                answers_sha256=sha256(encode(got)).hexdigest())


def run(action):
    case,end='sabre',464
    if action=='factor':
        folder=AREA/'sabre464/crossover'
        report={};base_cache={}
        for entry in json.loads((folder/'new.json').read_bytes()):
            name=entry['cohort']
            report[name]={}
            for arm in ('carry','bplus','catalogue'):
                wire=(folder/name/(arm+'.wire')).read_bytes()
                require(sha256(wire).hexdigest()==entry[arm]['sha256'],'different verified cold packet')
                obj=unpack(wire)
                tag,receipt,*rest=obj
                key=sha256(receipt).digest()
                if key not in base_cache:
                    r,codec=best_transport(receipt);base_cache[key]=len(r),codec
                paid,codec=base_cache[key]
                suffix,body_codec=best_transport([tag,*rest])
                require(len(wire)<=8+paid+len(suffix),'available separable codec is better than reported')
                report[name][arm]=dict(raw_receipt_bytes=len(receipt),compressed_receipt=paid,codec=codec,
                                       selected_suffix_plus_framing=8+len(suffix),suffix_codec=body_codec,
                                       delivered=len(wire),whole_compression_saving=8+paid+len(suffix)-len(wire))
        (folder/'factor.json').write_text(json.dumps(report,indent=2)+'\n')
        for name,a in report.items():
            print(name,[(k,d['compressed_receipt'],d['selected_suffix_plus_framing']) for k,d in a.items()],flush=True)
        return
    data=prepare(case,end)
    db=build_case(case,end) if action in ('controls','bplus') else None
    folder=AREA/(case+str(end))
    out=folder/'crossover'
    out.mkdir(parents=True,exist_ok=True)
    if action=='bplus':
        import compact_snapshot_hash
        import flat_sorted_source as flat
        import snapshot_hash_archive
        from ct_balance_log import route
        base=AREA.parent/'flat-sorted-source-2026-11-22'
        source=base/(case+str(end))/'receipt'
        history=snapshot_hash_archive.Archive(stride=2,top_level=3)
        material=flat.Material(db,history)
        previous=verified_journal(db.host,db.images['ordinary'],db.receipts['ordinary'])
    else:
        source=folder/'receipt' if action=='new' else data.parent
    receipt=source.read_bytes() if action!='screen' else b''
    packed_receipt=best_transport(receipt)[0] if receipt else b''
    signed=origin.prove(data.trust.origin,data.signed,data.evidence_tree,end,data.notes,digest_only=True)
    raw_cache={}
    rows=[]
    for name,q,ps in panels(data):
        epoch,n,pin,key,lo,hi,last=q
        local=out/name
        local.mkdir(exist_ok=True)
        expected=[data.external,[[p,data.raw[p]] for p in ps]]
        profile=dict(cohort=name,epoch=epoch,cut=n,key=key.decode(),lo=lo,hi=hi,latest=last,
                     original_positions=ps,raw_body_bytes=sum(len(data.raw[p]) for p in ps))
        if action=='controls':
            if n not in raw_cache:
                raw_cache[n]=raw_packet(data,n)
            profile['raw']=confirm(case,q,raw_cache[n],'raw',local,expected)
            body,_=original_frames(db,[[n,pin,key,lo,hi,last]])
            obj=[b'OCcarry1',receipt,signed,body]
            packet,format=best(obj,packed_receipt)
            profile['carry']=dict(**confirm(case,q,packet,'carry',local,expected),codec=format,
                                  source_proof_cbor=len(encode(body)),context_receipt=len(receipt))
        elif action=='bplus':
            profile.update(json.loads((local/'controls.json').read_bytes()))
            snapshot=history.snapshot(epoch)
            req=[(route(key),lo,hi,last)]
            plain=snapshot.prove(req,data.raw)
            packed=compact_snapshot_hash.compact(snapshot.head,req,plain)
            costs=[]
            for mode,evidence in [('full',plain),('compact',packed)]:
                obj=[b'OCBplus1',receipt,signed,previous,material.opening(epoch),evidence]
                packet,codec=best(obj,packed_receipt)
                costs.append((len(packet),mode,packet,codec,len(encode(evidence))))
            _,mode,packet,codec,eb=min(costs,key=lambda c:c[0])
            profile['bplus']=dict(**confirm(case,q,packet,'bplus',local,expected),mode=mode,codec=codec,
                                  source_proof_cbor=eb,context_receipt=len(receipt),
                                  alternatives={tag:size for size,tag,_,_,_ in costs})
        else:
            profile.update(json.loads((local/'controls.json').read_bytes()))
            if (local/'bplus.json').exists():
                profile['bplus']=json.loads((local/'bplus.json').read_bytes())['bplus']
            direct=query_packet(data.heads[epoch-1],key,lo,hi,latest=last)
            found=verify_query([digest(root) for root in data.heads[epoch-1]],key,lo,hi,direct,latest=last)
            sent=[data.raw[p] for p,_ in found]
            require([p for p,_ in found]==ps and [h for _,h in found]==[TreeHash.leaf(v) for v in sent],
                    'ordinary authenticated search changed the full original result')
            conditioned=derived.query(data.heads[epoch-1],key,lo,hi,found[-1][0] if last and found else None,
                                      [TreeHash.leaf(body) for body in sent])
            forms=[(b'OCdirect',direct),(b'OCknown1',conditioned)]
            # Exact sufficient break-even in the separable wire (8 framing
            # bytes); joint compression may do better or choose another arm.
            suffix=min((8+len(best_transport([tag,signed,proof,sent])[0]),tag.decode()) for tag,proof in forms)
            profile['separate_suffix_and_framing']=suffix[0]
            profile['sufficient_max_receipt_bytes']={arm:profile[arm]['bytes']-suffix[0]-1
                                                     for arm in ('raw','carry','bplus') if arm in profile}
            if action=='new':
                choices=[]
                for tag,proof in forms:
                    packet,codec=best([tag,receipt,signed,proof,sent],packed_receipt)
                    choices.append((len(packet),tag.decode(),packet,codec,len(proof)))
                _,mode,packet,codec,proof_bytes=min(choices,key=lambda c:c[0])
                profile['catalogue']=dict(**confirm(case,q,packet,'catalogue',local,expected),mode=mode,codec=codec,
                                          source_proof_cbor=proof_bytes,context_receipt=len(receipt),
                                          separate_receipt_bytes=len(packed_receipt),
                                          alternatives={tag:size for size,tag,_,_,_ in choices})
        profile['public_request_bytes']=len(encode(q))
        for arm in ('raw','carry','bplus','catalogue'):
            if arm in profile:
                profile[arm]['round_trip_bytes']=profile['public_request_bytes']+profile[arm]['bytes']
        (local/(action+'.json')).write_text(json.dumps(profile,indent=2)+'\n')
        rows.append(profile)
        print(name,[(k,profile[k]['bytes']) for k in ('raw','carry','bplus','catalogue') if k in profile],flush=True)
    (out/(action+'.json')).write_text(json.dumps(rows,indent=2)+'\n')


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--read':
        sys.stdout.buffer.write(encode(cold(sys.argv[2],decode(Path(sys.argv[3]).read_bytes()),sys.stdin.buffer.read())))
    else:
        p=argparse.ArgumentParser(description=__doc__)
        p.add_argument('action',choices=('controls','bplus','screen','new','factor'))
        run(p.parse_args().action)
