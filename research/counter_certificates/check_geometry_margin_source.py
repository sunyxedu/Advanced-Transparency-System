"""Run the geometry/residual projection from a real resolved MI margin/dual-issuer receipt and genuine external signatures."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
import os
from io import BytesIO
from tempfile import TemporaryDirectory
import tarfile
from pathlib import Path
import subprocess
from types import SimpleNamespace

import external_prefix_caps as caps
from check_flat_sorted_source import env
from check_online_slot_dictionary import infrastructure
from check_original_anchor_source import HOST
from ct_semantic_index import verified_journal
from dual_issuer_views import verify_views
import geometry_margin_source as geo
import margin_issued as issued
import margin_source as margin
from packed_digit_runs import require


def build(*,revision='354ffbb',name='geometry_margin_source',folder=geo.AREA,image=geo.APPROVED):
    root=Path.cwd();rel='research/counter_certificates/ct_semantic_vm'
    sdk=root/'tmp/ct-semantic-vm-2026-11-18';target=(folder/'rv-target').resolve();arch='riscv32im-risc0-zkvm-elf'
    settings=dict(os.environ,RUSTC=str(sdk/'rust/bin/rustc'),CARGO_TARGET_DIR=str(target),CARGO_NET_OFFLINE='true',
        CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"')
    folder.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder) as temp:
        stage=Path(temp).resolve()
        with tarfile.open(fileobj=BytesIO(subprocess.check_output(['git','archive',revision,rel]))) as archive:archive.extractall(stage,filter='data')
        subprocess.run(['cargo','build','--offline','--locked','--release','--target',arch,'--manifest-path',stage/rel/'step/Cargo.toml',
            '--bin',name],env=settings,check=True)
        dest=stage/'image';id_=subprocess.check_output([HOST,'pack',target/arch/'release'/name,dest],text=True).strip()
        require(id_==image,'different installed geometric source');program=dest.read_bytes()
        if (folder/'guest.bin').exists():require((folder/'guest.bin').read_bytes()==program,'different packed program')
        (folder/'guest.bin').write_bytes(program);(folder/'guest.id').write_text(id_+'\n')
        (folder/'rebuild.json').write_text(json.dumps(dict(image=id_,size=len(program),sha256=sha256(program).hexdigest(),
            commit=subprocess.check_output(['git','rev-parse',revision],text=True).strip()),indent=2)+'\n')


def inputs(case,n):
    _,trust,bi,host,notes=infrastructure(case,'ordinary',Path('tmp'));images={'ordinary':bi,'grouped':infrastructure(case,'grouped',Path('tmp'))[2]}
    home=margin.AREA/(case+str(n));pair=home/'joint.receipt';p=home/'joint.input';j=p.read_bytes()
    require(j[:40]==b'MIinput1'+bytes.fromhex(margin.IMAGE) and len(j)==444,'bad pinned joint input')
    fan=j[40:228];require(j[228:260]==bytes.fromhex(geo.dual.APPROVED),'wrong registered-view source');views=j[260:]
    signed,records=caps.decode((home/'sample').read_bytes())
    require(verified_journal(host,issued.IMAGE,pair)==issued.statement(fan,views),'unresolved or wrong joint source')
    issued.authorise(trust,images,host,pair,signed,notes,fan,views)
    return trust,images,host,notes,pair,fan,views,signed,records


def run(case,n,t,action,threads):
    trust,images,host,notes,parent,fan,views,signed,records=inputs(case,n);E=len(records);stop=E if t is None else t
    home=geo.AREA/(case+str(n)+(('-through-'+str(stop)) if stop!=E else ''));home.mkdir(parents=True,exist_ok=True)
    wire,expected,ar,where=geo.job(trust,images,fan,views,records[:stop],stop)
    if action=='prepare':
        (home/'input').write_bytes(wire);(home/'expected').write_bytes(expected.journal())
        refs=[(f.epoch,f.base,f.width,f.raw,f.keys,f.directory,f.columns,f.types) for f in ar.frames]
        (home/'public.cbor').write_bytes(caps.encode([signed,refs,ar.residuals]))
        print(case,n,stop,'private',len(wire),'groups',sum(len(x[1]) for x in records[:stop]),'distinct',len(ar.histories),flush=True);return
    require(wire==(home/'input').read_bytes() and expected.journal()==(home/'expected').read_bytes(),'different source projection')
    require((geo.AREA/'guest.id').read_text().strip()==geo.APPROVED,'incorrect approved geometry guest')
    if action in ('execute','prove'):
        opts=[] if action=='execute' else ['succinct'];out=home/('executed' if not opts else 'receipt');settings=env(Path('tmp'),threads)
        with (home/(action+'.log')).open('w') as f:
            subprocess.run([host,action,geo.AREA/'guest.bin',home/'input',out,*opts,parent],check=True,stdout=f,stderr=subprocess.STDOUT,env=settings)
        if action=='execute':
            require(out.read_bytes()==expected.journal(),'incorrect actual guest output')
            tests=[]
            def bad(label,input,refs):
                dirty=home/'bad.input';dirty.write_bytes(input)
                with (home/('invalid-'+label+'.log')).open('w') as f:
                    z=subprocess.run([host,'execute',geo.AREA/'guest.bin',dirty,home/'reject',*refs],env=settings,stdout=f,stderr=subprocess.STDOUT)
                require(z.returncode!=0,'accepted '+label);tests.append(label)
            for tag,offset in where.items():
                evil=bytearray(wire);evil[offset]^=1;bad(tag,evil,[parent])
            bad('missing-joint',wire,[]);bad('wrong-authentic-parent',wire,[margin.AREA/('sabre464' if case=='go' else 'go144')/'joint.receipt'])
            (home/'negative.json').write_text(json.dumps(tests)+'\n')
        print((home/(action+'.log')).read_text().strip(),flush=True);return
    verified=geo.authorise(trust,images,host,home/'receipt',signed,notes);require(verified==expected,'different genuine child')
    for e,frame in enumerate(ar.frames):
        f,path=ar.frame(e);geo.open_frame(verified,f,path);geo.read_residual(f,*ar.residuals[e])
        if e:
            old=records[e-1];margin.check_frame((None,verified.raw,E,verified.original_margins),e,*old[:1],old[1],old[2],old[3],old[4])
    for m in range(1,1<<len(ar.frames)):
        chosen=[i for i in range(len(ar.frames)) if m>>i&1];opened=[ar.frames[i] for i in chosen]
        geo.open_frames(verified,opened,ar.frame_proof(chosen))
    report=dict(epochs=E,covered=stop,registered_frames=len(ar.frames),keys=len(ar.histories),input_bytes=len(wire),
        proof_bytes=(home/'receipt').stat().st_size,sha256=sha256((home/'receipt').read_bytes()).hexdigest(),frame_root=verified.frames.hex(),
        all_frame_subsets=(1<<len(ar.frames))-1,nonempty_residuals=sum(bool(a or b) for a,b in ar.residuals))
    (home/'verified.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('build','prepare','execute','prove','verify'));p.add_argument('case',nargs='?');p.add_argument('n',type=int,nargs='?')
    p.add_argument('--through',type=int);p.add_argument('--threads',type=int,default=12)
    a=p.parse_args()
    if a.action=='build':build()
    else:run(a.case,a.n,a.through,a.action,a.threads)
