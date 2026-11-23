"""Stock-proof control gating two genuine original issuer histories and reusing the previous registered compact prefix."""

import argparse
import json
import os
from tempfile import TemporaryDirectory
from io import BytesIO
import tarfile
from pathlib import Path
import subprocess
from hashlib import sha256

from check_flat_sorted_source import env
from check_shared_window_service import open128
from ct_semantic_index import verified_journal
from dual_issuer_views import APPROVED,AREA,authorise,build_job,extend,prove_views,verify_views
from original_extension_indexes import build_case
from packed_digit_runs import require


HOST=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')


def build():
    revision='99dcc56'
    root=Path.cwd();rel='research/counter_certificates/ct_semantic_vm';sdk=root/'tmp/ct-semantic-vm-2026-11-18'
    AREA.mkdir(parents=True,exist_ok=True);target=(AREA/'rv-target').resolve();arch='riscv32im-risc0-zkvm-elf'
    settings=dict(os.environ,RUSTC=str(sdk/'rust/bin/rustc'),CARGO_TARGET_DIR=str(target),CARGO_NET_OFFLINE='true',
        CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"')
    with TemporaryDirectory(dir=AREA) as temp:
        src=Path(temp).resolve();original=subprocess.check_output(['git','archive',revision,rel])
        with tarfile.open(fileobj=BytesIO(original)) as archive:archive.extractall(src,filter='data')
        subprocess.run(['cargo','build','--offline','--locked','--release','--target',arch,'--manifest-path',
            src/rel/'step/Cargo.toml','--bin','dual_issuer_views'],env=settings,check=True)
        binfile=src/'packed';image=subprocess.check_output([HOST,'pack',target/arch/'release/dual_issuer_views',binfile],text=True).strip()
        require(image==APPROVED,'rebuild changed the approved guest memory image');program=binfile.read_bytes()
        if (AREA/'guest.bin').exists():require((AREA/'guest.bin').read_bytes()==program,'different exact packaged guest')
        (AREA/'guest.bin').write_bytes(program);(AREA/'guest.id').write_text(image+'\n')
        (AREA/'rebuild.json').write_text(json.dumps(dict(commit=subprocess.check_output(['git','rev-parse',revision],text=True).strip(),
            image=image,binary_sha256=sha256(program).hexdigest(),bytes=len(program)),indent=2)+'\n')


def data(case,n):return open128(case) if n==128 else build_case(case,n)


def run(case,n,old,action,threads):
    s=data(case,n);earlier=data(case,old) if old else None;old_i=len(earlier.views['ordinary'])-1 if old else 0
    prior=None if not old else build_job(earlier)[1];base=AREA/(case+str(n)+('-from-'+str(old) if old else ''))
    base.mkdir(parents=True,exist_ok=True);frontier=[]
    wire,claim,tree,rows=build_job(s,old_i,prior,save_frontier=frontier.append)
    if old:
        before=AREA/(case+str(old))/'live-frontier'
        if not before.exists():build_job(earlier,save_frontier=before.write_bytes)
        journals=[verified_journal(s.host,s.images[k],s.receipts[k]) for k in ('ordinary','grouped')]
        new_rows=zip(s.views['ordinary'][old_i+1:],s.views['grouped'][old_i+1:],strict=True)
        delta,next_state,saved=extend(s.trust,s.images,journals,prior,before.read_bytes(),claim.epochs,new_rows)
        require((delta,next_state,saved)==(wire,claim,frontier[0]),'retained delta-only publisher disagrees with historical rebuild')
        wire=delta
    (base/'live-frontier').write_bytes(frontier[0])
    sources=[s.receipts[k] for k in ('ordinary','grouped')];assumptions=[*sources]
    if old:assumptions.append(AREA/(case+str(old))/'receipt')
    if action=='prepare':
        (base/'input').write_bytes(wire);(base/'expected').write_bytes(claim.wire())
        print(case,n,old,len(wire),len(rows),flush=True);return
    require(wire==(base/'input').read_bytes() and claim.wire()==(base/'expected').read_bytes(),'native source fixtures changed')
    settings=env(Path('tmp'),threads);binary=AREA/'guest.bin';require((AREA/'guest.id').read_text().strip()==APPROVED,'wrong child image')
    if action in ('execute','prove'):
        typ=('succinct',) if action=='prove' else ();target='receipt' if typ else 'executed'
        with (base/(action+'.log')).open('w') as log:
            subprocess.run([HOST,action,binary,base/'input',base/target,*typ,*assumptions],env=settings,stdout=log,stderr=subprocess.STDOUT,check=True)
        if action=='execute':
            require((base/'executed').read_bytes()==claim.wire(),'different native execution output')
            bads=[]
            def reject(ident,v,refs):
                (base/'invalid').write_bytes(v)
                with (base/('invalid-'+ident+'.log')).open('w') as f:
                    checked=subprocess.run([HOST,'execute',binary,base/'invalid',base/'rejected',*refs],env=settings,stdout=f,stderr=subprocess.STDOUT)
                require(checked.returncode!=0,'accepted '+ident);bads.append(ident)
            reject('unresolved-grouped',wire,assumptions[:1]+assumptions[2:])
            reject('altered-interior-or-old-frontier',wire[:-1]+bytes([wire[-1]^1]),assumptions)
            if old:reject('missing-prior-prefix',wire,sources)
            (base/'negative.json').write_text(json.dumps(bads))
        print((base/(action+'.log')).read_text().strip(),flush=True);return
    certified=authorise(s.trust,s.images,s.host,base/'receipt',s.signature,s.notes)
    require(certified==claim,'different approved compact views')
    checked=0;totals={}
    for mask in range(1,1<<len(rows)):
        ids=[i for i in range(len(rows)) if mask>>i&1];proof=prove_views(tree,ids);selected=[rows[i] for i in ids]
        verify_views(certified,selected,proof);checked+=1
        if len(ids) in (1,len(rows)):totals[','.join(map(str,ids))]=len(proof)
        a=list(selected[0]);a[-1]=bytes([a[-1][0]^1])+a[-1][1:]
        try:verify_views(certified,[tuple(a),*selected[1:]],proof)
        except ValueError:pass
        else:raise AssertionError('different original BG2 pin accepted')
    out=dict(epoch_count=claim.epochs,all_subset_membership_checks=checked,all_cut_bytes=totals[','.join(map(str,range(len(rows))))],
        stock_bytes=(base/'receipt').stat().st_size,sha256=sha256((base/'receipt').read_bytes()).hexdigest(),earlier_size=old,
        original_raw=claim.raw.hex(),approved=APPROVED,view_root=claim.views.hex())
    (base/'verified.json').write_text(json.dumps(out,indent=2)+'\n');print(out,flush=True)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('action',choices=('build','prepare','execute','prove','verify'))
    a.add_argument('case',choices=('go','sabre'),nargs='?');a.add_argument('n',type=int,nargs='?');a.add_argument('--old',type=int,default=0)
    a.add_argument('--threads',type=int,default=12);x=a.parse_args()
    if x.action=='build':build()
    else:run(x.case,x.n,x.old,x.action,x.threads)
