"""Exercise cold two-sided selective scans against the original signed issuer and all requested raw and native pins."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import bidirectional_cover_service as two
from check_derived_source_cut import pack, unpack
import check_extended_source_queries as original
from check_mixed_cover_suffix import installed
from check_shared_window_service import wanted
import external_prefix_caps as caps
import flat_sorted_source as flat
import mixed_source_frames as frames
from original_extension_indexes import build_case
from packed_digit_runs import require
import shared_window_genesis as genesis
import shared_window_genesis_head as head
import shared_window_service as windows
import snapshot_hash_archive as index
import snapshot_window_service as static

ROOT = Path('tmp')
BH = ROOT/'flat-sorted-source-2026-11-22'
HISTORY = ROOT/'history-layout-2026-11-22'
OUT = ROOT/'bidirectional-cover-calendar-2026-11-23'


def cold(case, kind, req, wire):
    trusted,bh = installed(case,ROOT,HISTORY)
    tag,size,pin,sites,deadline,questions = unpack(req)
    require(tag==b'BWask001','wrong original two-sided request')
    qs=windows.read_questions(questions)
    label,ctx,body=unpack(wire)
    require(label==b'BWreply1','wrong two-sided cold envelope')
    approved=frames.opened(trusted.s,kind,bh,ctx)
    require((approved.anchor.last.size,approved.anchor.last.raw)==(size,pin),'different original source terminal')
    return two.read(approved,qs,body,allowed=set(sites),deadlines=deadline)


def requests(s, frameset, kind, broad):
    views=s.views[kind]
    end=frameset.cuts[-1]
    old=frameset.cuts[1]
    prev=frameset.cuts[-2]
    early=next(k for names in s.labels[:old.size] for k in names)
    late=next(k for names in s.labels[prev.size:end.size] for k in names)
    missing=b'not-issued-in-the-window-sample'
    assert all(missing not in names for names in s.labels)
    qs=[]
    def add(epoch,size,key,lo,hi,last):
        _,_,aux=windows.release(kind,views[epoch])
        qs.append([epoch,size,s.tree.at(size).root,key,lo,hi,last,aux])
    for i,cut in enumerate(frameset.cuts):
        add(i,cut.size,missing,cut.size,cut.size,False)
    add(old.epoch,old.size,early,0,old.size,False)
    add(old.epoch,old.size,missing,0,old.size,True)
    for key in (late,missing):
        add(end.epoch,end.size,key,prev.size,end.size,False)
        add(end.epoch,end.size,key,prev.size,end.size,True)
    if broad:
        add(end.epoch,end.size,early,0,end.size,False)
        add(end.epoch,end.size,late,0,end.size,True)
    return qs


def reject(f):
    try:
        f()
    except (ValueError, AssertionError):
        return
    raise AssertionError('accepted a damaged historical proof')


def run(case):
    end=144 if case=='go' else 464
    s=build_case(case,end)
    archive=index.Archive()
    material=flat.Material(s,archive)
    m=SimpleNamespace(s=s,frames=material,archive=archive)
    folder=OUT/case
    folder.mkdir(parents=True,exist_ok=True)
    tip=material.cuts[-1]
    c=tip.epoch-2
    sites=[0,c]
    calendar=[cut.size for cut in material.cuts[1:]]
    report=dict(signed_size=s.sources['ordinary'][2],raw=end,calendar=calendar,
                static_archive_sites=sites,ordinary_source_receipt=(BH/(case+str(end))/'receipt').stat().st_size,
                cases={})
    for kind in ('ordinary','grouped'):
        ctx=frames.actual_context(m,kind,BH)
        approved=frames.opened(s,kind,(BH/'approved/flat_sorted_source.id').read_text().strip(),ctx)
        for broad in (False,True):
            cohort='crossing' if broad else 'late-narrow'
            qs=requests(s,material,kind,broad)
            truth=tuple(wanted(s,qs))
            eligible=[tip.epoch]*len(qs)
            req=pack([b'BWask001',end,tip.raw,sites,eligible,windows.pack_questions(qs)])
            body=two.build(m,kind,qs,choices=[c]*len(qs),allowed=set(sites),deadlines=eligible)
            wire=pack([b'BWreply1',ctx,body])
            target=folder/(kind+'-'+cohort)
            target.with_suffix('.question').write_bytes(req)
            target.with_suffix('.wire').write_bytes(wire)
            checked=subprocess.run([sys.executable,Path(__file__).resolve(),case,'--kind',kind,'--read',
                                    target.with_suffix('.question'),target.with_suffix('.wire')],
                                   capture_output=True,check=True)
            result=json.loads(checked.stdout)
            expected=sha256(caps.encode(truth)).hexdigest()
            assert result['digest']==expected
            old=frames.build(m,kind,qs,c,True)
            assert frames.read(s,kind,qs,approved,old)==truth
            later,_=static.build(s,material,archive,kind,qs,mode='latest')
            assert static.read(approved,qs,later)==truth
            native=original.native(s,kind,qs)
            native_wire=pack(native)
            assert tuple(original.cold(s,kind,qs,unpack(native_wire)))==truth
            link=head.prove(s.trust.origin,s.signature,s.tree,end,s.notes)
            replay,_=genesis.pack(link,s.raw,None)
            replayed,_=genesis.read(s.trust,kind,calendar,qs,replay,s.reader,s.wasm,s.notes,transport_batch=256)
            assert tuple(replayed)==truth
            if not broad:
                wrong=deepcopy(body)
                wrong[4][0][0][0]+=b'X'
                reject(lambda:two.read(approved,qs,wrong,allowed=set(sites),deadlines=eligible))
                wrong=deepcopy(body)
                wrong[4][0][1]=[]
                if body[4][0][1]:
                    reject(lambda:two.read(approved,qs,wrong,allowed=set(sites),deadlines=eligible))
                wrong=deepcopy(body)
                q=next(i for i,v in enumerate(wrong[1]) if len(v)>1)
                wrong[1][q]=[c]
                reject(lambda:two.read(approved,qs,wrong,allowed=set(sites),deadlines=eligible))
                wrongqs=deepcopy(qs)
                wrongqs[-1][-1]=bytes(32)
                reject(lambda:two.read(approved,wrongqs,body,allowed=set(sites),deadlines=eligible))
                reject(lambda:two.read(approved,qs,body,allowed=set(sites),deadlines=[0]*len(qs)))
            report['cases'][kind+'-'+cohort]=dict(
                requests=len(qs),raw_and_aux_pins=len(material.cuts),returned=sum(map(len,truth)),
                original_direct_checked_body=expected,
                mixed_full_bytes=len(wire),mixed_payload_bytes=len(pack(body)),
                old_whole_tail_bytes=len(pack([b'BWreply1',ctx,old])),
                old_whole_tail_records=end-material.cuts[c].size,
                all_indexed_tip_bytes=len(pack([b'BWreply1',ctx,later])),
                original_native_bytes=len(native_wire),direct_genesis_zstd_bytes=len(replay),**result['work'])
    (folder/'service.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=['go','sabre'])
    p.add_argument('--read',nargs=2,type=Path)
    p.add_argument('--kind',choices=['ordinary','grouped'],default='ordinary')
    args=p.parse_args()
    if args.read:
        answer,work=cold(args.case,args.kind,*(v.read_bytes() for v in args.read))
        print(json.dumps(dict(digest=sha256(caps.encode(answer)).hexdigest(),work=work)))
    else:
        run(args.case)
