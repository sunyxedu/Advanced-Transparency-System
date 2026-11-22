"""Compare actual native RV32 construction for original BI/BG2, OSlot, flat and the coordinate source."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace

from check_flat_sorted_source import env as native_env
from check_scaled_go_trace import build as scaled
from check_run_source_proof import ROOT,APPROVED
from check_shared_window_service import open128
import checkpoint_manifest as manifest
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
import flat_sorted_source as flat
import group_boundary_log as groups
import online_slot_anchor as os_anchor
import online_slot_dictionary as os_dict
from original_extension_indexes import build_case
import run_position_source as runs
from shared_issuance_cover import Catalogue
from shared_manifest_source import stored_frame
from snapshot_hash_archive import Archive as FlatArchive


ORIGINAL=Path('tmp/horizon-projection-2026-11-21')
SLOT=Path('tmp/online-slot-anchor-2026-11-22')
FLAT=Path('tmp/flat-sorted-source-2026-11-22/approved')
COST=Path('tmp/large-original-source-2026-11-22/target/release/run_source_cost')


def large_source():
    previous=open128('go')
    raw,tree,labels,bank,vs,_,info=scaled(Path('tmp/go-scaled-direct-2026-11-22'),save=False)
    p=previous.trust.rules()
    roots=previous.sources['ordinary'][2:]
    assert previous.signature[1]==len(raw) and previous.signature[2]==tree.at(len(raw)).root
    signature=[*previous.signature[:3],[],*previous.signature[4:]]
    assert signed_link(previous.trust.origin,signature,bank.states[-1].state,previous.notes)==roots
    actual={'ordinary':(p,bank.states[-1],*roots)}
    views={'ordinary':list(vs.values())}
    assert views['ordinary'][:len(previous.views['ordinary'])]==previous.views['ordinary']
    bundles=[bank.issuance(i) for i in vs]
    # Group nodes already held by the original BI posting archive. No BG2 endpoint is asserted at 49k.
    handles={}
    for k,archive in bank.base.index.ends.items():
        for part in archive.nodes:
            if part is not None and part.left is None:
                assert part.item.inputs==1
                n=part.history
                handles[k,n.ref.first]=n
    retained=SimpleNamespace(group_nodes=handles)
    return SimpleNamespace(raw=raw,labels=labels,tree=tree,ordinary=bank,grouped=retained,views=views,sources=actual,
                           catalogues={'ordinary':Catalogue(actual['ordinary'],bundles)},earlier=previous,
                           images=previous.images,trust=previous.trust,host=previous.host,
                           signature=signature,notes=previous.notes,wasm=previous.wasm,reader=previous.reader)


def source_manifest(s):
    result=[]
    v=s.views['ordinary']
    for i,(a,b) in enumerate(zip(v,v[1:])):
        h,nodes=stored_frame(s,i,a.size,b.size,rows=True)
        result.append(manifest.Manifest(s.trust.policy,a.size,h.count,h.tiles,tuple((k,v.ref) for k,v in nodes)))
        assert h.statement==result[-1].statement()
    return result


def oslot(s,frames,priors):
    p=s.trust.rules()
    native=os_dict.Source('ordinary',s.sources['ordinary'])
    edges=[native.frame_proof(i,s.catalogues['ordinary'],m) for i,m in enumerate(frames,1)]
    tip=os_dict.retained(native,edges)[-1]
    return os_anchor.job(s.trust,frames,tip,priors)


def make(case,n):
    big=n==49152
    if big:s=large_source()
    else:s=open128(case) if n==128 else build_case(case,n)
    area=ROOT/(case+str(n))/'control'
    area.mkdir(parents=True,exist_ok=True)
    keys=('ordinary',) if big else ('ordinary','grouped')
    frames=source_manifest(s)
    cp=b'CPCARRY1'+s.trust.policy+n.to_bytes(8,'big')+len(frames).to_bytes(4,'big')+s.ordinary.states[-1].vm
    bi=s.ordinary.job()
    if big:
        bg=None
        journals=[bi[1]]
    else:
        journals=[verified_journal(s.host,s.images[k],s.receipts[k]) for k in keys]
        assert bi[1]==journals[0]
        g=groups.Archive(s.trust.rules(),s.tree,s.raw,joint_births=True)
        for i,m in enumerate(frames):
            a,b=s.views['ordinary'][i:i+2]
            _,nodes=stored_frame(s,i,a.size,b.size,rows=True)
            before,after=s.ordinary.states[i:i+2]
            g.ingest(SimpleNamespace(journal=m.statement(),before=before.vm,after=after.vm),m,nodes)
        bg=g.job(s.trust)
        assert bg[1]==journals[1]
    priors=list(zip([bytes.fromhex(s.images[k]) for k in keys],journals))
    names=[(s.images[k],k) for k in keys]
    for k,data in zip(keys,journals,strict=True):(area/(k+'.journal')).write_bytes(data)
    carry=s.trust.raw_image.hex(),'carry'
    (area/'carry.journal').write_bytes(cp)
    actual={}
    if not big:
        if n==128:
            cpfile=Path('tmp/recursive-source-2026-11-20')/('source-'+case)/str(len(frames))/'source.receipt'
        else:
            cpfile=Path('tmp/large-original-source-2026-11-22')/case/str(n)/'published'/str(len(frames))/'source.receipt'
        assert verified_journal(s.host,s.trust.raw_image.hex(),cpfile)==cp
        actual=dict(s.receipts,carry=cpfile)
    found={}
    mat=runs.Material(s)
    def entry(name,program,io,assumptions):
        data,claim=io
        (area/(name+'.input')).write_bytes(data)
        (area/(name+'.expected')).write_bytes(claim)
        found[name]=dict(program=str(program),receive=assumptions,private_bytes=len(data),public_bytes=len(claim))
    entry('BI',ORIGINAL/'final-binary_issuances.bin',bi,[carry])
    if bg is not None:
        entry('BG2',ORIGINAL/'final-registered_rows.bin',bg,[carry])
    entry('RC',APPROVED/'run_position_source.bin',mat.job(priors),names)
    flatmat=flat.Material(s,FlatArchive())
    entry('BH',FLAT/'flat_sorted_source.bin',flatmat.job(priors),names)
    os_priors=list(priors)
    extra=list(names)
    if big:
        # OSlot's format requires two authority journals and a separate terminal CARRY1.
        # Only BI covers the 270 experimental views. The extra genuine BG2 authority ends at 128.
        bgid=s.images['grouped']
        early=verified_journal(s.host,bgid,s.earlier.receipts['grouped'])
        (area/'earlier-grouped.journal').write_bytes(early)
        os_priors.append((bytes.fromhex(bgid),early))
        extra.append((bgid,'earlier-grouped'))
    entry('OSlot',SLOT/'online_slot_checkpoint.bin',oslot(s,frames,os_priors),[*extra,carry])
    meta=dict(jobs=found,original_proofs={k:str(p) for k,p in actual.items()},host=str(s.host),
              source='actual fully authenticated issuer' if not big else 'computed terminal BI statement on the signed 49k sample, with held sizes 0,16,20,128; original 10-bit BG2 cannot represent 10,200 groups',
              original_size=n,additional_coordinate_proof=mat.witness_bytes,
              additional_flat_proof=sum(len(p) for p in flatmat.openings))
    (area/'jobs.json').write_text(json.dumps(meta,indent=2)+'\n')
    return area,meta


def measure(area,names=None):
    meta=json.loads((area/'jobs.json').read_bytes());out={}
    env=native_env(Path('tmp'),8)
    for k,v in meta['jobs'].items():
        if names and k not in names:continue
        actual=meta['original_proofs']
        if actual:
            cmd=[meta['host'],'execute',v['program'],area/(k+'.input'),area/(k+'.journal'),
                 *(actual[name] for image,name in v['receive'])]
        else:
            cmd=[COST,v['program'],area/(k+'.input'),area/(k+'.journal')]
            for image,name in v['receive']:cmd.extend([image,area/(name+'.journal')])
        with (area/(k+'.log')).open('w') as log:subprocess.run(cmd,check=True,env=env,stdout=log,stderr=log)
        assert (area/(k+'.journal')).read_bytes()==(area/(k+'.expected')).read_bytes()
        text=(area/(k+'.log')).read_text()
        match=re.search(r'user_cycles=(\d+) segments=(\d+)',text)
        assert match
        out[k]=dict(native_user_cycles=int(match[1]),segments=int(match[2]),**v)
        (area/(k+'.measured.json')).write_text(json.dumps(out[k],indent=2)+'\n')
        print(k,out[k],flush=True)
    return out


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['stage','run','both'])
    p.add_argument('case',choices=['go','sabre'])
    p.add_argument('size',type=int)
    p.add_argument('--arms',nargs='+')
    arg=p.parse_args()
    if arg.action in ('stage','both'):make(arg.case,arg.size)
    if arg.action in ('run','both'):measure(ROOT/(arg.case+str(arg.size))/'control',arg.arms)
