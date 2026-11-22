"""Read under the original historical BI/BG2 pins using a single resumed range certificate."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import alphabetic_range_service as ranges
import alphabetic_source as alphabetic
import check_mapper_ranges_extended as extension
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from original_extension_indexes import build_case
import rank_batch_service as native_directory
import rank_source_windows as original_projection
import shared_window_codec as transport


def fail(action,expected=None):
    try:
        action()
    except ValueError as error:
        if expected:
            assert expected in str(error),str(error)
        return
    raise AssertionError("historically uncovered transition accepted")


def run(case,end,folder):
    _,pub,base_image,image,range_image=extension.resume_plan(case,end,folder,native=True)
    s=build_case(case,end)
    home=folder/case/str(end)/'resume-native'
    receipt=(home/'receipt').read_bytes()
    journal=verified_journal(s.host,image,home/'receipt')
    assert journal==(home/'expected').read_bytes()
    sets=extension.patterns(s)
    metrics={}
    for name,q in sets.items():
        truth=extension.oracle(s.raw,s.labels,q)
        original=s.requests['ordinary'] if name=='dense' else None
        values={}
        for kind in ('ordinary','grouped'):
            if original is not None:
                qs=s.requests[kind]
            else:
                from shared_window_service import release
                last=len(s.views[kind])-1
                mapping=release(kind,s.views[kind][last])[2]
                qs=[[last,*r,mapping] for r in q]
            native=s.sources[kind]
            ctx=caps.encode([receipt,alphabetic.compact_claim(kind,native,qs),s.signature])
            prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
            approved=ranges.bind_source(kind,s.trust,range_image,s.images[kind],prior,journal,s.signature,s.notes,prefix_image=base_image)
            prices={}
            for weighted in (False,True):
                packet,planned=ranges.build(s,pub,kind,qs,weighted=weighted)
                physical,_=transport.encode(packet)
                confirmed,actual=ranges.cold(kind,s.trust,image,range_image,s.images[kind],s.host,s.notes,qs,ctx,
                                             transport.decode(physical),prefix_image=base_image)
                assert confirmed==truth and planned['cost']==actual['bytes']-actual['table_bytes']
                prices['weighted' if weighted else 'regular']=dict(response=len(physical)+len(ctx),structural_query=len(physical),
                                                                    ranges=len(packet[2]))
            if kind=='ordinary':
                alternative,_=native_directory.build(s,qs)
                assert native_directory.read(native,qs,alternative)[0]==truth
                wire,_=transport.encode(caps.decode(alternative))
                prices['native_BI']=len(wire)+len(caps.encode([s.receipts[kind].read_bytes(),s.signature]))
            if name=='absent':
                last,full,raw,k,lo,hi,h,app=qs[0]
                stop=pub.spans[0].hi
                short=[[last,full,raw,k,lo,stop,h,app]]
                old_packet,_=ranges.build(s,pub,kind,short)
                assert ranges.read(kind,approved,short,old_packet)[0]==((),) and len(old_packet[2])==1
                fail(lambda:ranges.read(kind,approved,qs,old_packet),'unchecked original source range')
                fail(lambda:ranges.bind_source(kind,s.trust,range_image,s.images[kind],prior,journal,s.signature,s.notes,
                                              prefix_image='00'*32),'unapproved prefix index')
            values[kind]=prices
        metrics[name]=dict(queries=len(q),prices=values)
    result=dict(original_size=end,signed=s.sources['ordinary'][2],source_epochs=pub.epochs,
                old_size=pub.archives[0].size,assumptions=json.loads((home/'job.json').read_bytes())['assumptions'],
                receipt_bytes=len(receipt),receipt_sha256=sha256(receipt).hexdigest(),workloads=metrics)
    (home/'checks.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return {n:(x['prices']['ordinary']['regular']['response'],x['prices']['ordinary']['native_BI']) for n,x in metrics.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('end',type=int)
    p.add_argument('--folder',type=Path,default=Path('tmp/range-source-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(run(a.case,a.end,a.folder),sort_keys=True))
