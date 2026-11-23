"""Prepare and verify shared true native SHA reachability statements on signed original Go and CT histories."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from build_raw_gap_guest import HOST,run as guest
from check_extended_source_queries import questions
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from check_shared_window_service import wanted
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from partial_raw_gap_service import prepare,ranges,plan,delivery,read
from partial_wasm_guard import ROOT
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import pack_questions,read_questions,release
import shared_window_codec as codec

ENTRY=Path(__file__).resolve()


def prim(case,n):
    home=ROOT/(case+str(n))
    s=obtain(case,n)
    mask=caps.decode((home/'reads').read_bytes())
    return home,s,ranges_for(s.raw,mask)


def ranges_for(rows,mask):
    return [ranges(len(row),v) for row,v in zip(rows,mask,strict=True)]


def make(case,n,budget):
    home,s,runs=prim(case,n)
    chosen=plan(runs,budget)
    pk,job,journal,tree,blocks=prepare(s.raw,chosen)
    path=home/('b'+str(budget));path.mkdir(exist_ok=True,parents=True)
    (path/'native.job').write_bytes(job);(path/'native.journal').write_bytes(journal)
    (path/'schedule').write_bytes(caps.encode(chosen))
    r=dict(n=n,gaps=tree.count,selected_blocks=blocks,witness_bytes=len(job),receipt_journal=journal.hex(),
           public_sha=sha256(caps.encode([v for v,_ in pk])).hexdigest())
    (path/'prepared.json').write_text(json.dumps(r,indent=2)+'\n')
    print(r,flush=True)


def pack_cases(case,n,budget,*,pages=False):
    home,s,runs=prim(case,n)
    source=home/('b'+str(budget));base=home/(('p' if pages else 'b')+str(budget))
    chosen=caps.decode((source/'schedule').read_bytes());packets,job,journal,tree,_=prepare(s.raw,chosen)
    assert job==(source/'native.job').read_bytes() and journal==(source/'native.journal').read_bytes()
    receipt=(base/'native.receipt').read_bytes() if tree.count else b''
    tests={}
    dates=[release('ordinary',v)[0] for v in s.views['ordinary'][1:]]
    directory=None
    if pages:
        from raw_gap_pages import Pages
        directory=Pages(packets,job,dates)
        assert directory.journal==(base/'native.verified').read_bytes()
    for j,end in enumerate(dates):
        for role in ('ordinary','grouped'):
            qs=questions(s,role,False)
            # Preserve the actual earlier issuer state and include both a latest and a complete raw window.
            qs=[q for q in qs if q[0]<=j+1]
            auxiliary=release(role,s.views[role][j+1])[2];root=s.tree.at(end).root
            absent=b'gap-proof-control-absent'
            ks=next((sorted(a) for a in s.labels[:end] if a),[absent])
            qs+=[[j+1,end,root,k,0,end,last,auxiliary] for k in [absent,ks[0]] for last in (False,True)]
            from collections import Counter
            frequency=Counter(k for names in s.labels[:end] for k in set(names))
            rare=min(frequency,key=lambda k:(frequency[k],k)) if frequency else absent
            popular=max(frequency,key=lambda k:(frequency[k],k)) if frequency else absent
            few=[]
            for t in range(j+2):
                size,raw,aux=release(role,s.views[role][t])
                for k,last in ((rare,False),(popular,True),(absent,False)):
                    few.append([t,size,raw,k,0,size,last,aux])
            for cohort,q in [('sparse',qs),('few',few)]+([('all',s.requests[role])] if j==len(dates)-1 else []):
                expected=wanted(s,q);positions={p for ans in expected for p,_ in ans}
                sig=signed.prove(s.trust.origin,s.signature,s.tree,end,s.notes)
                obj=delivery(s.raw,packets,tree,end,positions,dates[:j+1],sig,receipt)
                if pages:
                    obj[0]=b'RGpage01'
                    obj[4],obj[5]=directory.prefix(sum(len(links) for _,links in packets[:end]))
                rep=len(obj[3]);wire,method=best_transport(obj)
                warm=list(obj);warm[3]=b'';installed,enc=best_transport(warm)
                # Strong literal competitor can use each of the three existing layouts and identical compressors.
                opts=[best_transport([b'RGfull01',sig,dates[:j+1],k,genesis.record_tape(s.raw[:end],k)]) for k in range(3)]
                full,fmethod=min(opts,key=lambda v:len(v[0]));tag,signal,cal,k,data=transport(full)
                assert genesis.records(data,k,end)==list(s.raw[:end]) and signal==sig and cal==dates[:j+1]
                f=base/f'{role}-{end}-{cohort}';f.mkdir(exist_ok=True)
                for name,blob in [('wire',wire),('warm',installed),('raw-control',full),('dates',caps.encode(dates[:j+1])),
                                  ('req',codec.encode(pack_questions(q))[0]),('expected',caps.encode([sha256(caps.encode(v)).digest() for v in expected]))]:
                    (f/name).write_bytes(blob)
                tests[f.name]=dict(full_bytes=len(full),cold_bytes=len(wire),warm_bytes=len(installed),receipt_bytes=rep,
                                   compressed=method,literal_codec=fmethod,asks=len(q),positions=len(positions),
                                   raw_output_bytes=sum(len(s.raw[i]) for i in positions),membership_hashes=len(obj[5])//32)
    (base/'packets.json').write_text(json.dumps(tests,indent=2)+'\n')
    print(case,n,len(tests),flush=True)


def child(case,role,area,raw,warm,pages=False,sparse=False,spans=None):
    _,trust,_,wasm,vm,go=config(case)
    guard=ROOT/case/('guard-sparse' if sparse else 'guard')/'check'
    profile=json.loads((guard.parent/'profile.json').read_bytes())
    assert profile['policy']==trust.policy.hex() and sha256(guard.read_bytes()).hexdigest()==profile['sha256']
    dates=caps.decode((area/'dates').read_bytes());q=read_questions(codec.decode((area/'req').read_bytes()))
    if raw:
        tag,sig,c,k,tape=transport((area/'raw-control').read_bytes());assert tag==b'RGfull01' and c==dates
        ans,stats=genesis.read_rows(trust,role,dates,q,sig,genesis.records(tape,k,dates[-1]),vm,wasm,go,
                                   through_terminal=True,transport_batch=256)
    else:
        packet=transport((area/('warm' if warm else 'wire')).read_bytes())
        pin=(ROOT/('raw-span.id' if spans is not None else 'raw-gap-pages.id' if pages else 'raw-gap.id')).read_text().strip()
        approved=Path('installed.journal').read_bytes() if warm else None
        ans,stats=read(trust,role,dates,q,packet,pin,Path('stock-verifier').resolve(),guard,go,
                       installed_journal=approved,sparse=sparse)
    return caps.encode([sha256(caps.encode(v)).digest() for v in ans]),stats


def verify(case,n,budget,pages=False,sparse=False,spans=None):
    stem='span'+str(spans)+'-' if spans is not None else 'p' if pages else 'b'
    base=ROOT/(case+str(n))/(stem+str(budget));checks={}
    store,_,_,wasm,vm,go=config(case)
    guard=ROOT/case/('guard-sparse' if sparse else 'guard')/'check'
    for name,v in json.loads((base/'packets.json').read_bytes()).items():
        role=name.split('-')[0];area=(base/name).resolve();result={}
        for key,flags in [('cold',[]),('installed',['--warm']),('literal',['--raw'])]:
            with TemporaryDirectory() as folder:
                tmp=Path(folder)
                for f in (store/'trust',wasm,vm,go,guard,guard.parent/'profile.json',ROOT/'raw-sha.so',
                          ROOT/('raw-span.id' if spans is not None else 'raw-gap-pages.id' if pages else 'raw-gap.id')):
                    link=tmp/f;link.parent.mkdir(parents=True,exist_ok=True);link.symlink_to(f.resolve())
                (tmp/'stock-verifier').symlink_to(HOST.resolve())
                if key=='installed' and v['receipt_bytes']:
                    # The authorized reader installed the independently verified journal, priced in the cold arm.
                    (tmp/'installed.journal').symlink_to((base/'native.verified').resolve())
                elif key=='installed':(tmp/'installed.journal').write_bytes(b'')
                cmd=[sys.executable,ENTRY,'child',case,str(n),str(budget),'--area',str(area),'--role',role,*flags,
                     *(['--pages'] if pages else []),*(['--sparse-memory'] if sparse else []),
                     *(['--spans',str(spans)] if spans is not None else [])]
                r=subprocess.run(cmd,cwd=tmp,capture_output=True)
                if r.returncode:raise RuntimeError(r.stderr.decode())
                assert r.stdout==(area/'expected').read_bytes()
                result[key]=json.loads(r.stderr)
        checks[name]=result
    (base/('sparse-memory-checked.json' if sparse else 'checked.json')).write_text(json.dumps(checks,indent=2)+'\n');print(case,n,len(checks),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('make','prove','pack','verify','child'));p.add_argument('case',choices=('go','sabre'))
    p.add_argument('n',type=int);p.add_argument('budget',type=int)
    p.add_argument('--area',type=Path);p.add_argument('--role');p.add_argument('--raw',action='store_true');p.add_argument('--warm',action='store_true')
    p.add_argument('--pages',action='store_true')
    p.add_argument('--sparse-memory',action='store_true')
    p.add_argument('--spans',type=int)
    a=p.parse_args()
    if a.action=='make':make(a.case,a.n,a.budget)
    if a.action=='prove':
        job=ROOT/(a.case+str(a.n))/('b'+str(a.budget))/'native.job'
        for step in ('execute','prove','verify'):guest(job,step)
    if a.action=='pack':pack_cases(a.case,a.n,a.budget,pages=a.pages)
    if a.action=='verify':verify(a.case,a.n,a.budget,a.pages,a.sparse_memory,a.spans)
    if a.action=='child':
        result,stats=child(a.case,a.role,a.area,a.raw,a.warm,a.pages,a.sparse_memory,a.spans)
        sys.stdout.buffer.write(result);print(json.dumps(stats),file=sys.stderr)
