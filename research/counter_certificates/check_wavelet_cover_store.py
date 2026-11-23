"""Recover previously sealed native cover proofs from a shared historical rank/select index."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import subprocess
import sys
from time import perf_counter
from types import SimpleNamespace

from check_derived_source_cut import pack,unpack
from check_mixed_cover_suffix import installed
from check_shared_window_service import wanted
from ct_semantic_index import verified_journal
import cover_digest_store as old
import covering_history as certified
import external_prefix_caps as caps
from original_extension_indexes import build_case
from scaled_go_direct_source import original
import shared_window_service as questions
from snapshot_hash_archive import read
import wavelet_cover_store as shared

ROOT=Path('tmp')
HISTORY=ROOT/'history-layout-2026-11-22'
OUT=ROOT/'bidirectional-cover-calendar-2026-11-23'


def cold(case,kind,request,wire):
    trusted,_=installed(case,ROOT,HISTORY)
    s=trusted.s
    tag,raw_size,raw_root,query_data=unpack(request)
    if tag!=b'CWread01':
        raise ValueError('invalid original window request')
    qs=questions.read_questions(query_data)
    ctx,packet=unpack(wire)
    image=(HISTORY/'cover-approved/covering_history.id').read_text().strip()
    base=bytes.fromhex((ROOT/'flat-sorted-source-2026-11-22/approved/flat_sorted_source.id').read_text().strip())
    auth=certified.open_source(kind,s.trust,image,base,s.images[kind],s.host,s.notes,qs,ctx)
    if (auth[0].size,auth[0].raw)!=(raw_size,raw_root):
        raise ValueError('different original source horizon')
    answer=certified.read(kind,auth,qs,packet)
    return sha256(caps.encode(answer)).hexdigest()


def run(case):
    s=None
    if case=='large':
        _,_,_,_,raw,_,_=original()
        end=len(raw)
    else:
        end=144 if case=='go' else 464
        s=build_case(case,end)
        raw=s.raw
    f=HISTORY/'cover-files'/(case+'-b16.archive')
    oldwire=f.read_bytes()
    pin=bytes.fromhex(json.loads((f.parent/(case+'-digest-store.json')).read_bytes())['16']['sha256'])
    a=old.load(oldwire,raw,pin,terminal_size=end)
    body=shared.convert(oldwire,end)
    outfile=OUT/(case+'-wavelet.archive')
    outfile.write_bytes(body)
    b=shared.load(outfile.read_bytes(),raw,sha256(body).digest(),terminal_size=end)
    assert a.bands==b.bands and a.catalogue.root()==b.catalogue.root()
    pool=lambda file:file[16+int.from_bytes(file[8:16],'big'):]
    assert pool(oldwire)==pool(body)
    rng=Random(189484)
    trials=sum_cost=selected_checks=0
    timings=[0.0,0.0]
    for band,old_layout,new in zip(a.bands,a.layouts,b.layouts):
        for _ in range(12):
            if band.count:
                j=rng.randrange(band.count)
                k,p=old_layout.keys[j]
                k2,e,p2=b.routing.select_event(band.size,j)
                assert (k,p)==(k2,p2) and b.routing.sorted_rank(band.size,e)==j
                selected_checks+=1
                qs=[(k,max(0,p-10),min(p+11,band.size),False),(k,0,p+1,True),(0,0,band.size,False)]
            else:
                qs=[(0,0,0,False)]
            start=perf_counter();oldproof=old_layout.prove(qs,raw);mid=perf_counter()
            newproof=new.prove(qs,raw);stop=perf_counter()
            timings[0]+=mid-start;timings[1]+=stop-mid
            assert oldproof==newproof and read(band,qs,newproof)==read(band,qs,oldproof)
            assert new.hashes==old_layout.hashes
            sum_cost+=new.hashes
            trials+=1
    report=dict(terminal=end,bands=len(a.bands),occurrences=b.routing.events,rank_planes=len(b.routing.planes),
                materialized_historical_indices_removed=sum(band.count for band in a.bands),lookup_trials=trials,
                old_rank_checks=selected_checks,old_archive_bytes=len(oldwire),wavelet_archive_bytes=len(body),
                shared_digest_pool_bytes=len(pool(body)),identical_hidden_joins=sum_cost,extra_on_demand_leaf_hashes=b.leaves.calls,
                reader_shared_rank_directory_entries=sum(len(v.prefix) for v in [b.routing.delimiter,*b.routing.planes]),
                sample_generator_seconds=dict(expanded=timings[0],wavelet=timings[1]))
    if s is not None:
        image=(HISTORY/'cover-approved/covering_history.id').read_text().strip()
        base=bytes.fromhex((ROOT/'flat-sorted-source-2026-11-22/approved/flat_sorted_source.id').read_text().strip())
        receipt=(HISTORY/case/str(end)/'cover-existing/receipt').read_bytes()
        reports={}
        for kind in ('ordinary','grouped'):
            qs=s.requests[kind]
            ctx=caps.encode([receipt,verified_journal(s.host,s.images[kind],s.receipts[kind]),s.signature])
            auth=certified.open_source(kind,s.trust,image,base,s.images[kind],s.host,s.notes,qs,ctx)
            assert auth[2]==b.catalogue.root()
            m=SimpleNamespace(cuts=[auth[0]])
            start=perf_counter()
            cp=certified.build(s,m,b,kind,qs,early=True)
            elapsed=perf_counter()-start
            cp0=certified.build(s,m,a,kind,qs,early=True)
            assert cp==cp0
            ans=certified.read(kind,auth,qs,cp)
            assert ans==tuple(wanted(s,qs))
            payload=pack([ctx,cp])
            target=OUT/(case+'-wavelet-'+kind)
            target.with_suffix('.question').write_bytes(pack([b'CWread01',auth[0].size,auth[0].raw,questions.pack_questions(qs)]))
            target.with_suffix('.wire').write_bytes(payload)
            check=subprocess.run([sys.executable,Path(__file__).resolve(),case,'--kind',kind,'--read',
                                  target.with_suffix('.question'),target.with_suffix('.wire')],capture_output=True,check=True)
            digest=sha256(caps.encode(ans)).hexdigest()
            assert check.stdout.decode().strip()==digest
            reports[kind]=dict(questions=len(qs),positions=sum(map(len,ans)),cold_wrapped_bytes=len(payload),
                               public_receipt_bytes=len(receipt),wavelet_build_seconds=elapsed,
                               detached_received_sha256=digest)
        report['actual_stock_source']=reports
    (OUT/(case+'-wavelet.json')).write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=['go','sabre','large'])
    p.add_argument('--kind',choices=['ordinary','grouped'],default='ordinary')
    p.add_argument('--read',nargs=2,type=Path)
    args=p.parse_args()
    if args.read:
        print(cold(args.case,args.kind,*(v.read_bytes() for v in args.read)),flush=True)
    else:
        run(args.case)
