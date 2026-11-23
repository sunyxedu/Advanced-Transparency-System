"""Resolve a real parent projection and check an old native hash cut under the actual source authority."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from blind_native_receipt import prepare,deliver,read
from build_raw_gap_guest import HOST,ROOT as BASE,SDK,PINNED_RUSTC,VM
from check_byte_row_projection import profile,guards
import byte_row_projection as byte
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from check_shared_window_service import wanted
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
import shared_window_codec as codec
from shared_window_service import read_questions

ROOT=Path('tmp/blind-native-program-2026-11-23')
PARENT=Path('tmp/byte-row-projection-2026-11-23')
ENTRY=Path(__file__).resolve()


def build(two_way=False):
    name='two-way' if two_way else 'approved'
    crate=(ROOT/('two-guest' if two_way else 'guest')).resolve();(crate/'src').mkdir(exist_ok=True,parents=True)
    (crate/'Cargo.toml').write_text('[package]\nname="blind-native-cut"\nversion="0.1.0"\nedition="2021"\n'
            '[dependencies]\nrisc0-zkvm={version="=3.1.0", default-features=false,features=["std"]}\n'
            '[features]\ntwo-way=[]\n[workspace]\n[profile.release]\nopt-level=3\npanic="abort"\n')
    shutil.copyfile(VM/'Cargo.lock',crate/'Cargo.lock');shutil.copyfile(VM/'diagnostics/blind_native_cut.rs',crate/'src/main.rs')
    image=(PARENT/'approved.id').read_text().strip()
    (crate/'src/parent.id').write_bytes(bytes.fromhex(image))
    machine='riscv32im-risc0-zkvm-elf';dest=(BASE/'rv-target').resolve()
    e=dict(os.environ,RUSTC=str(PINNED_RUSTC),CARGO_TARGET_DIR=str(dest))
    e['CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS']='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"'
    subprocess.run(['cargo','build','--offline','--release',*(['--features','two-way'] if two_way else []),'--target',machine,'--manifest-path',crate/'Cargo.toml'],env=e,check=True)
    child=subprocess.check_output([HOST,'pack',dest/machine/'release/blind-native-cut',ROOT/(name+'.bin')],text=True).strip()
    (ROOT/(name+'.id')).write_text(child+'\n')
    print('guest',child,flush=True)


def material(case,role,two_way=False):
    n=144 if case=='go' else 464
    s=obtain(case,n);dates=[v.size for v in s.views['ordinary'][1:]]
    home=PARENT/(case+str(n))
    pl,_=profile(s,case);parent=byte.prepare(s.raw,pl,dates)
    assert parent.journal==(home/'exact.verified').read_bytes()
    # A common cost unit is used only for selecting the division of native hash work.
    prices=(8,1,64,1) if two_way else (7,1,32)
    job,journal,compiled=prepare(s,parent,dates,role,prices)
    return s,dates,home,parent,prices,job,journal,compiled


def make(case,role,two_way=False):
    s,dates,home,parent,prices,job,journal,c=material(case,role,two_way)
    area=ROOT/(f'{case}-{role}'+('-two' if two_way else ''));area.mkdir(exist_ok=True,parents=True)
    (area/'input').write_bytes(job);(area/'expected').write_bytes(journal)
    (area/'parent').write_bytes((home/'exact.receipt').read_bytes())
    p,a,v,roots=c
    print(case,role,len(job),len(a.sent),len(p.gates),len(p.positions),flush=True)


def stock(case,role,two_way=False):
    name='two-way' if two_way else 'approved'
    dest=ROOT/(f'{case}-{role}'+('-two' if two_way else ''));e=dict(os.environ,RISC0_SERVER_PATH=str(SDK/'sdk/r0vm'),RAYON_NUM_THREADS='8')
    e.pop('RISC0_DEV_MODE',None)
    stages=[['execute',ROOT/(name+'.bin'),dest/'input',dest/'executed',dest/'parent'],
            ['prove',ROOT/(name+'.bin'),dest/'input',dest/'receipt','succinct',dest/'parent'],
            ['verify',(ROOT/(name+'.id')).read_text().strip(),dest/'receipt',dest/'verified']]
    for cmd in stages:
        f=subprocess.run([HOST,*cmd],env=e,check=True,text=True,capture_output=True)
        print(f.stdout,flush=True)
        if cmd[0]!='prove':assert (dest/('executed' if cmd[0]=='execute' else 'verified')).read_bytes()==(dest/'expected').read_bytes()


def pack_all(case,role,two_way=False):
    s,dates,home,parent,prices,job,journal,compiled=material(case,role,two_way)
    area=ROOT/(f'{case}-{role}'+('-two' if two_way else ''));assert (area/'verified').read_bytes()==journal
    receipt=(area/'receipt').read_bytes();summary={}
    for cohort in ('few','all'):
        original=home/f'{role}-{dates[-1]}-{cohort}'
        req=(original/'req').read_bytes();qs=read_questions(codec.decode(req));expected=wanted(s,qs)
        positions={i for row in expected for i,_ in row}
        wire=deliver(s,parent,dates,role,prices,compiled,qs,positions,receipt)
        strong,method=best_transport(wire);warm=wire.copy();warm[3]=b'';w0,_=best_transport(warm)
        d=area/cohort;d.mkdir(exist_ok=True)
        (d/'packet').write_bytes(strong);(d/'req').write_bytes(req);(d/'calendar').write_bytes(caps.encode(dates))
        golden=caps.encode([sha256(caps.encode(v)).digest() for v in expected])
        assert golden==(original/'expected').read_bytes();(d/'golden').write_bytes(golden)
        summary[cohort]=dict(asks=len(qs),outputs=len(positions),cold=len(strong),without_seal=len(w0),
                             codec=method,cut_words=len(wire[-1])//32,returned_hash_proof=len(wire[8])//32,
                             old_raw_cut=len(wire[4][1])//32)
    (area/'sizes.json').write_text(json.dumps(summary,indent=2)+'\n');print(summary,flush=True)


def child(case,role,area,two_way=False):
    name='two-way' if two_way else 'approved'
    _,trust,_,_,_,go=config(case)
    binary,predicate=guards(case,True)
    packet=transport((area/'packet').read_bytes());dates=caps.decode((area/'calendar').read_bytes())
    qs=read_questions(codec.decode((area/'req').read_bytes()))
    ans,stats=read(trust,role,dates,qs,packet,(ROOT/(name+'.id')).read_text().strip(),Path('stock-verifier').resolve(),
                   binary,go,predicate=predicate[:2] if predicate else None)
    return caps.encode([sha256(caps.encode(v)).digest() for v in ans]),stats


def check(case,role,two_way=False):
    name='two-way' if two_way else 'approved'
    import sys
    dest=ROOT/(f'{case}-{role}'+('-two' if two_way else ''));out={}
    store,_,_,_,_,go=config(case)
    binary,_=guards(case,True)
    for cohort in ('few','all'):
        inputs=dest/cohort
        with TemporaryDirectory() as folder:
            tmp=Path(folder)
            for f in (store/'trust',go,binary,ROOT/(name+'.id')):
                d=tmp/f;d.parent.mkdir(parents=True,exist_ok=True);d.symlink_to(f.resolve())
            (tmp/'stock-verifier').symlink_to(HOST.resolve())
            for filename in ('packet','req','calendar'):(tmp/filename).symlink_to((inputs/filename).resolve())
            r=subprocess.run([sys.executable,ENTRY,'child',case,role,*(['--two-way'] if two_way else [])],cwd=tmp,capture_output=True)
            if r.returncode:raise RuntimeError(r.stderr.decode())
            assert r.stdout==(inputs/'golden').read_bytes();out[cohort]=json.loads(r.stderr)
    (dest/'checked.json').write_text(json.dumps(out,indent=2)+'\n')
    print(case,role,'both original cohorts checked',flush=True)


if __name__=='__main__':
    import sys
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('build','make','stock','pack','check','child'))
    p.add_argument('case',nargs='?',choices=('sabre','go'));p.add_argument('role',nargs='?',choices=('ordinary','grouped'))
    p.add_argument('--two-way',action='store_true')
    a=p.parse_args()
    if a.action=='build':build(a.two_way)
    elif a.action=='make':make(a.case,a.role,a.two_way)
    elif a.action=='stock':stock(a.case,a.role,a.two_way)
    elif a.action=='pack':pack_all(a.case,a.role,a.two_way)
    elif a.action=='check':check(a.case,a.role,a.two_way)
    else:
        ans,stats=child(a.case,a.role,Path('.'),a.two_way);sys.stdout.buffer.write(ans);print(json.dumps(stats),file=sys.stderr)
