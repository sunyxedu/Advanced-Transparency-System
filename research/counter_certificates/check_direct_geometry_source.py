"""Independently verify a direct sparse reconstruction from a genuine old BI/CARRY cut and a sole stock dual issuer."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
import subprocess

from check_dual_issuer_views import data
from check_flat_sorted_source import env
from check_original_anchor_source import HOST
from ct_semantic_index import verified_journal
import direct_geometry_source as direct
import dual_issuer_views as dual
import external_prefix_caps as caps
import geometry_margin_source as shape
from margin_issued import source_files
from packed_digit_runs import require


def run(case,n,stop,action,threads):
    s=data(case,n);_,parent=source_files(case,n);dy=verified_journal(HOST,dual.APPROVED,parent)
    existing=dual.authorise(s.trust,s.images,HOST,parent,s.signature,s.notes);E=existing.epochs
    stop=E if stop is None else stop
    home=direct.AREA/(case+str(n)+('-through-'+str(stop) if stop!=E else ''));home.mkdir(exist_ok=True,parents=True)
    # The direct emitter can access only actual original archived source data and native catalogue pointers.
    # It has no raw, labels, per-position fanout, MFframe1, joint receipt, or MF surface to consult.
    restricted=SimpleNamespace(**{k:getattr(s,k) for k in ('ordinary','grouped','trust','sources','images','views')})
    wire,expected,ar,frames,offsets,work=direct.original_job(restricted,dy,stop)
    if action=='prepare':
        (home/'input').write_bytes(wire);(home/'expected').write_bytes(expected.journal());(home/'sample').write_bytes(caps.encode((s.signature,frames)))
        (home/'work.json').write_text(json.dumps(work,indent=2)+'\n');print(case,n,stop,len(wire),work,flush=True);return
    require(wire==(home/'input').read_bytes() and expected.journal()==(home/'expected').read_bytes(),'unmatched native input')
    if action in ('execute','prove'):
        args=[] if action=='execute' else ['succinct'];target=home/('executed' if not args else 'receipt');settings=env(Path('tmp'),threads)
        with (home/(action+'.log')).open('w') as f:
            subprocess.run([HOST,action,direct.AREA/'guest.bin',home/'input',target,*args,parent],check=True,stdout=f,stderr=subprocess.STDOUT,env=settings)
        if action=='execute':
            require(target.read_bytes()==expected.journal(),'actual guest produced a different geometric frame root')
            rejected=[]
            def bad(kind,msg,priors):
                p=home/'invalid';p.write_bytes(msg)
                with (home/('bad-'+kind+'.log')).open('w') as f:
                    r=subprocess.run([HOST,'execute',direct.AREA/'guest.bin',p,home/'rejected',*priors],env=settings,stdout=f,stderr=subprocess.STDOUT)
                require(r.returncode!=0,'accepted '+kind);rejected.append(kind)
            for tag,offset in offsets.items():
                msg=bytearray(wire);msg[offset]^=1;bad(tag,msg,[parent])
            bad('absent-parent',wire,[]);other=source_files('sabre',464)[1] if case=='go' else source_files('go',144)[1]
            bad('other-genuine-parent',wire,[other]);(home/'negatives.json').write_text(json.dumps(rejected)+'\n')
        print((home/(action+'.log')).read_text().strip(),flush=True);return
    cert=direct.authorise(s.trust,s.images,HOST,home/'receipt',s.signature,s.notes);require(cert==expected,'false installed direct source')
    reference_n=144 if case=='go' and n==128 else n
    other=shape.cold_sample(case,reference_n);first=shape.authorise(other.trust,other.images,other.host,other.receipt,other.signed,other.notes)
    if reference_n==n:require(cert.views==first.views and cert.raw==first.raw,'different authentic registered issuances')
    else:require(cert.raw==other.archive.frames[stop].raw,'different previously registered original prefix')
    for e,f in enumerate(ar.frames):
        require(f==other.archive.frames[e] and ar.residuals[e]==other.archive.residuals[e],'changed old native geometry/margins')
        shape.open_frame(cert,*ar.frame(e));shape.read_residual(f,*ar.residuals[e])
        for k in ar.histories:
            path=shape.key_proof(ar,e,[k])
            require(path==shape.key_proof(other.archive,e,[k]) and shape.read_keys(f,[k],path)[k]==
                    tuple(row for row in ar.histories[k] if row[0]<=e),'different old key lookup')
    require(reference_n!=n or stop!=E or cert.frames==first.frames,'two true sources give different catalogue roots')
    failures=[]
    for what,imgs,signature in [('foreign-native-profile',{**s.images,'ordinary':s.images['grouped']},s.signature),
                                  ('different-original-signature-link',s.images,[*s.signature[:2],bytes(32),*s.signature[3:]])]:
        try:direct.authorise(s.trust,imgs,HOST,home/'receipt',signature,s.notes)
        except ValueError:failures.append(what)
        else:raise AssertionError('accepted '+what)
    out=dict(covered=stop,full=E,frames_root=cert.frames.hex(),prior_mf_catalogue=False,reader_rejections=failures,
        frame_bytes_match=True,old_dual_root=cert.views.hex(),external_raw=cert.raw.hex(),parent_sha256=sha256(parent.read_bytes()).hexdigest(),
        receipt_bytes=(home/'receipt').stat().st_size,sha256=sha256((home/'receipt').read_bytes()).hexdigest(),**work)
    (home/'verified.json').write_text(json.dumps(out,indent=2)+'\n');print(out,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('build','prepare','execute','prove','verify'))
    p.add_argument('case',nargs='?');p.add_argument('n',type=int,nargs='?');p.add_argument('--through',type=int);p.add_argument('--threads',type=int,default=12)
    a=p.parse_args()
    if a.action=='build':
        from check_geometry_margin_source import build
        build(revision='f3cd72c',name='direct_geometry_source',folder=direct.AREA,image=direct.APPROVED)
    else:run(a.case,a.n,a.through,a.action,a.threads)
