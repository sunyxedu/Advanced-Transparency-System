"""Compare the sealed run-index with the same actual raw, issuer-pinned and cold whole-message controls."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from alphabetic_source import compact_claim
from check_alphabetic_menu_large import sha_meter
from check_extended_source_queries import questions
from check_native_crossover import RANGE_HOME,SORTED_HOME,PREFIX_HOME
from check_run_source_proof import inputs,ROOT,APPROVED
from check_shared_window_service import wanted
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from native_crossover_reader import carriage,public_config
import run_position_source as source
import shared_window_codec as codec
from shared_window_service import pack_questions


def detached(case,kind,q,packet):
    src=Path(__file__).with_name('run_position_reader.py').resolve()
    native='ordinary' if kind=='raw' else kind
    conf=public_config(case,native)
    paths=[Path('tmp/horizon-projection-2026-11-21')/(case+'128')/'trust',
           Path('tmp/horizon-projection-2026-11-21')/('final-binary_issuances.id' if native=='ordinary' else 'final-registered_rows.id'),
           APPROVED/'run_position_source.id',ROOT/'strict/run_position_source.id',Path('tmp/online-slot-anchor-2026-11-22/online_slot_checkpoint.id'),conf.host,conf.notes,conf.reader,conf.wasm,
           RANGE_HOME/'resume/alphabetic_ranges.id',RANGE_HOME/'alphabetic_source.id',PREFIX_HOME/'alphabetic_source.id',
           SORTED_HOME/'approved/flat_sorted_source.id']
    with TemporaryDirectory() as tmp:
        for p in paths:
            dest=Path(tmp)/p
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.symlink_to(p.resolve())
        return subprocess.run([sys.executable,src,case,kind,q.resolve(),packet.resolve()],capture_output=True,cwd=tmp)


def run(case,n,*,strict=False):
    s,m,area=inputs(case,n)
    if strict:area=area/'control/strict'
    image=((ROOT/'strict' if strict else APPROVED)/'run_position_source.id').read_text().strip()
    cert=area/'receipt'
    statement=verified_journal(s.host,image,cert)
    assert statement==(area/'expected').read_bytes()
    costs={}
    for role in ('ordinary','grouped','raw'):
        origin=role if role!='raw' else 'ordinary'
        native=s.sources[origin]
        journal=verified_journal(s.host,s.images[origin],s.receipts[origin])
        accepted=source.bind(s.trust,role,s.images[origin],journal,statement,s.signature,s.notes,[])
        costs[role]={}
        for many in (False,True):
            cohort='complete_popular' if many else 'rare_latest_and_absence'
            out=area/'queries'/role/cohort
            out.mkdir(parents=True,exist_ok=True)
            original=questions(s,origin,many)
            expected=caps.encode(wanted(s,original))
            qs=[r[1:-1] for r in original] if role=='raw' else original
            batch=qs if role=='raw' else pack_questions(qs)
            request=out/'request';request.write_bytes(codec.encode(batch)[0])
            pri=compact_claim(origin,native,[] if role=='raw' else qs)
            seen={}
            variants={}
            for mode in ('window','latest'):
                packet=source.build(s,m,role,qs,mode)
                h=sha256(caps.encode(packet)).hexdigest()
                if h in seen:
                    variants[mode]=dict(same_as=seen[h])
                    continue
                seen[h]=mode
                with sha_meter() as meter:
                    ans,work=source.read(role,accepted,qs,packet)
                assert caps.encode(ans)==expected
                standard,brotli,opts=carriage([b'QXruns02' if strict else b'QXruns01',cert.read_bytes(),s.signature,[pri,packet]])
                for enc,data in [('sw',standard),('br11',brotli)]:
                    path=out/(mode+'.'+enc);path.write_bytes(data)
                    call=detached(case,role,request,path)
                    assert call.returncode==0,(role,call.stderr[-1000:])
                    assert call.stdout==expected
                variants[mode]=dict(standard=len(standard),brotli11=len(brotli),response_bytes=min(len(standard),len(brotli)),
                    directory=len(packet[4][0]),native_opening=len(packet[4][1]),raw_openings=work['raw_openings'],
                    body_hash_blocks=meter['blocks'],scope_nodes=len(m.store.versions),sha256=sha256(min((standard,brotli),key=len)).hexdigest())
                if not many:
                    # The caller's historical native map or raw root is a public input.
                    changed=[list(v) for v in qs]
                    if role=='raw':
                        chosen=next(v[0] for v in changed if v[0]>0)
                        for v in changed:
                            if v[0]==chosen:v[1]=bytes(32)
                    else:
                        for v in changed:
                            if v[0]==1:v[-1]=bytes(32)
                    bad=out/'wrong-request'
                    bad.write_bytes(codec.encode(changed if role=='raw' else pack_questions(changed))[0])
                    assert detached(case,role,bad,out/(mode+'.sw')).returncode!=0
            costs[role][cohort]=dict(variants=variants,requests=len(qs),raw_answer_sha256=sha256(expected).hexdigest())
    (area/'queries.json').write_text(json.dumps(costs,indent=2)+'\n')
    print({k:{c:v['variants']['window']['response_bytes'] for c,v in m.items()}for k,m in costs.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=['sabre','go'])
    p.add_argument('n',type=int)
    p.add_argument('--strict',action='store_true')
    a=p.parse_args()
    run(a.case,a.n,strict=a.strict)
