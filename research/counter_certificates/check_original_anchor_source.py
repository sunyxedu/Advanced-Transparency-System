"""Build, run and independently verify the genuine CPCARRY-derived original key and raw-operand projection."""

import argparse
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from tempfile import TemporaryDirectory
import tarfile
import json
import os
from pathlib import Path
from shutil import which
import subprocess

import external_prefix_caps as caps
from check_flat_sorted_source import env
from check_shared_window_service import open128
from ct_semantic_index import verified_journal
from original_anchor_projection import assemble,optimize
from original_anchor_source import APPROVED_PROJECTION as PROJECTION,AREA,authorise,export_sample,load_sample,make_job,open_row
from original_extension_indexes import build_case
from packed_digit_runs import require
from rank_page_cover import split_size
from struct import pack


SDK=Path('tmp/ct-semantic-vm-2026-11-18').resolve()
HOST=SDK/'target/release/ct-semantic-host'


def build():
    revision='86266b689e83239588deb77420fed66ee2d845bd'
    relative='research/counter_certificates/ct_semantic_vm'
    target=(AREA/'rv-target').resolve();arch='riscv32im-risc0-zkvm-elf'
    flags='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"'
    settings=dict(os.environ,RUSTC=str(SDK/'rust/bin/rustc'),CARGO_TARGET_DIR=str(target),
        CARGO_NET_OFFLINE='true',CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS=flags)
    AREA.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=AREA) as temp:
        stage=Path(temp).resolve()
        payload=subprocess.check_output(['git','archive',revision,relative])
        with tarfile.open(fileobj=BytesIO(payload)) as archive:archive.extractall(stage,filter='data')
        crate=stage/relative
        # The original toolchain embedded assertion locations. Normalize the private copy used by the approved image.
        subprocess.run([SDK/'rust/bin/rustfmt','--edition','2021','--config','skip_children=true',crate/'checkpoint_hash.rs'],check=True)
        subprocess.run([which('cargo'),'build','--offline','--locked','--release','--target',arch,'--manifest-path',
            crate/'step/Cargo.toml','--bin','original_anchor_source'],env=settings,check=True)
        rebuilt=stage/'guest.bin'
        image=subprocess.check_output([HOST,'pack',target/arch/'release/original_anchor_source',rebuilt],text=True).strip()
        require(image==PROJECTION,'new guest binary differs from the checked projection')
        program=rebuilt.read_bytes()
        if (AREA/'guest.bin').exists():require(program==(AREA/'guest.bin').read_bytes(),'different exact packaged binary')
        (AREA/'guest.bin').write_bytes(program);(AREA/'guest.id').write_text(image+'\n')
        manifest=dict(guest_commit=revision,image=image,program=sha256(program).hexdigest(),bytes=len(program),
            normalized_checkpoint_hash_sha256=sha256((crate/'checkpoint_hash.rs').read_bytes()).hexdigest())
        (AREA/'build.json').write_text(json.dumps(manifest,indent=2)+'\n')


def actual(case,n):
    s=open128(case) if n<=128 else build_case(case,n)
    dates=[v.size for v in s.views['ordinary']]
    require(n in dates and n,'expected a real published nonempty CPCARRY cutoff')
    epoch=dates.index(n)
    if n<=128:
        receipt=Path('tmp/recursive-source-2026-11-20')/('source-'+case)/str(epoch)/'source.receipt'
    else:receipt=Path('tmp/large-original-source-2026-11-22')/case/str(n)/'published'/str(epoch)/'source.receipt'
    signed=s.signature
    if n!=dates[-1]:
        prefix=Path('tmp/causal-cochange-origin-2026-11-23')/(case+str(n))/'early.signature'
        require(prefix.exists(),'missing separately checked early raw signature')
        signed=caps.decode(prefix.read_bytes())
    return s,epoch,receipt,signed


def prepare(case,n):
    home=AREA/(case+str(n));home.mkdir(exist_ok=True,parents=True)
    s,epochs,parent,signed=actual(case,n);j=verified_journal(s.host,s.trust.raw_image.hex(),parent)
    expected,job,rows,paths,names,offsets=make_job(s,epochs,j)
    (home/'input').write_bytes(job);(home/'expected').write_bytes(expected.journal())
    (home/'offsets.json').write_text(json.dumps(offsets))
    export_sample(home,s.raw[:n],names,rows,paths,signed,parent)
    print(case,n,len(rows),sum(map(lambda r:len(r.spans),rows)),len(job),s.trust.raw_image.hex(),flush=True)


def execute(case,n,action,threads):
    home=AREA/(case+str(n));sample=load_sample(case,n)
    require(sample.image==PROJECTION,'wrong detached approval')
    configuration=env(Path('tmp'),threads);prog=AREA/'guest.bin';parent=sample.parent_receipt
    if action=='prove':
        with (home/'prove.log').open('w') as f:
            subprocess.run([HOST,'prove',prog,home/'input',home/'receipt','succinct',parent],env=configuration,stdout=f,stderr=subprocess.STDOUT,check=True)
        return
    with (home/'execute.log').open('w') as f:
        subprocess.run([HOST,'execute',prog,home/'input',home/'executed',parent],env=configuration,stdout=f,stderr=subprocess.STDOUT,check=True)
    require((home/'executed').read_bytes()==(home/'expected').read_bytes(),'actual RV32 execution produced a different catalogue')
    wrong=Path('tmp/recursive-source-2026-11-20')/('source-'+('go' if case=='sabre' else 'sabre'))/'2'/'source.receipt'
    job=(home/'input').read_bytes();offsets=json.loads((home/'offsets.json').read_text());out=[]
    def reject(tag,b,assumptions):
        (home/'negative.input').write_bytes(b)
        with (home/('bad-'+tag+'.log')).open('w') as f:
            z=subprocess.run([HOST,'execute',prog,home/'negative.input',home/'rejected',*assumptions],env=configuration,
                stdout=f,stderr=subprocess.STDOUT)
        require(z.returncode!=0,'accepted incorrect source '+tag);out.append(tag)
    for k in ('group','raw_fragment','position','coordinate'):
        if k not in offsets:continue
        a=offsets[k];d=bytearray(job);d[a]^=0x80;reject(k,bytes(d),[parent])
    reject('wrong-prior',job,[wrong]);reject('no-prior',job,[])
    # A nested, partly ragged caller-selected cover plus an interior-only key exercises the general statement.
    s,epochs,real,_=actual(case,n);names=list(sample.names.values());shortest=min(sample.names)
    def custom(epoch,view,key,positions):
        if epoch==0:return () if key==int.from_bytes(shortest,'big') else None
        if epoch!=epochs and epoch!=1 or (epoch==epochs and key==int.from_bytes(shortest,'big')):return None
        split=split_size(view.size)
        return tuple(sorted({(0,view.size),(0,split),(split,view.size-split),(view.size-1,1)}))
    alt,example,_,_,_,other=make_job(s,epochs,verified_journal(s.host,s.trust.raw_image.hex(),real),names=names,choose=custom)
    (home/'arbitrary.input').write_bytes(example)
    with (home/'arbitrary.log').open('w') as f:
        subprocess.run([HOST,'execute',prog,home/'arbitrary.input',home/'arbitrary.journal',parent],env=configuration,stdout=f,stderr=subprocess.STDOUT,check=True)
    require((home/'arbitrary.journal').read_bytes()==alt.journal() and alt.journal()!=(home/'expected').read_bytes(),
            'arbitrary native anchor set or selective earlier coverage was not recomputed')
    a=other['coordinate'];invalid=bytearray(example);invalid[a:a+16]=pack('>QQ',0,3)
    reject('non-native-span',bytes(invalid),[parent])
    (home/'negatives.json').write_text(json.dumps(out));print(case,n,(home/'execute.log').read_text().strip(),out,flush=True)


def verify(case,n):
    sample=load_sample(case,n);s,e,parent,signed=actual(case,n);home=sample.folder
    held=authorise(s.trust,PROJECTION,s.host,sample.receipt,sample.signed,s.notes)
    require(held.journal()==(home/'expected').read_bytes(),'resolved receipt changed the expected projection')
    reads=bodies=anchors=0
    for index,(row,proof) in enumerate(zip(sample.rows,sample.paths,strict=True)):
        open_row(held,index,row,proof);key=sample.names[row.key]
        require(row.positions==tuple(p for p,labels in enumerate(s.labels[:row.n]) if key in labels),'incorrect complete native key history')
        target=sample.tree.at(row.n);require(target.root==row.raw,'incorrect original raw root')
        plan=optimize(row.n,row.positions,fixed=row.spans)
        words=[target.subroot(*span) for span in plan.words];raw=[sample.raw[p] for p in row.positions]
        result=assemble(row.n,row.positions,row.raw,row.cover,raw,row.spans,words)
        require(result==tuple((p,s.raw[p]) for p in row.positions),'incorrect original checked body or order')
        reads+=1;bodies+=len(raw);anchors+=len(row.spans)
    chosen=next((i for i,r in enumerate(sample.rows) if r.positions and r.n>1),None);require(chosen is not None,'expected original hits')
    item=sample.rows[chosen];rejected=[]
    def bad(tag,fn):
        try:fn()
        except (ValueError,RuntimeError,subprocess.CalledProcessError):rejected.append(tag);return
        raise AssertionError('accepted '+tag)
    for tag,change in [('route',{'key':bytes(32)}),('cut',{'n':item.n+1}),('lost-position',{'positions':item.positions[:-1]}),
                       ('raw',{'raw':bytes(32)}),('operand',{'cover':bytes(32)})]:
        bad(tag,lambda change=change:open_row(held,chosen,replace(item,**change),sample.paths[chosen]))
    operand=next((r for r in sample.rows if r.spans and r.positions),None)
    require(operand is not None,'expected a real challenged subtree')
    at=sample.tree.at(operand.n);schedule=optimize(operand.n,operand.positions,fixed=operand.spans)
    ws=[at.subroot(*x) for x in schedule.words];bs=[sample.raw[p] for p in operand.positions]
    bad('corrupt-original-body',lambda:assemble(operand.n,operand.positions,operand.raw,operand.cover,
        [bs[0]+b'x',*bs[1:]],operand.spans,ws))
    altered=tuple(x for x in operand.spans[1:])
    alt=optimize(operand.n,operand.positions,fixed=altered)
    bad('different-span-list',lambda:assemble(operand.n,operand.positions,operand.raw,operand.cover,bs,altered,
        [at.subroot(*x) for x in alt.words]))
    bad('wrong-approved-projection',lambda:authorise(s.trust,s.trust.raw_image.hex(),s.host,sample.receipt,sample.signed,s.notes))
    bad('mismatched-signature',lambda:authorise(s.trust,PROJECTION,s.host,sample.receipt,
        [*sample.signed[:2],bytes(32),*sample.signed[3:]],s.notes))
    report=dict(case=case,rows=reads,occurrence_openings=bodies,anchor_openings=anchors,proof_bytes=sample.receipt.stat().st_size,
        projected_image=PROJECTION,parent_image=held.parent.hex(),parent_receipt=str(parent),
        resolved_sha256=sha256(sample.receipt.read_bytes()).hexdigest(),rejected=rejected)
    (home/'verified.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('action',choices=('build','prepare','execute','prove','verify'))
    a.add_argument('case',choices=('go','sabre'),nargs='?');a.add_argument('n',type=int,nargs='?');a.add_argument('--threads',type=int,default=8)
    o=a.parse_args()
    if o.action=='build':build()
    elif o.action=='prepare':prepare(o.case,o.n)
    elif o.action=='verify':verify(o.case,o.n)
    else:execute(o.case,o.n,o.action,o.threads)
