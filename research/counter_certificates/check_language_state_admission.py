"""Audit the two actual ABI layouts and reject false roots, holes, source receipts and old/new historical assertions."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from check_language_handoff_service import detached
import external_prefix_caps as caps
import language_handoff_service as service
import language_source_transport as split
from licensed_projection_receiver import decode
from monotone_graph import Reader
from packed_digit_runs import require
import shared_window_codec as codec
from shared_window_service import read_questions,pack_questions


def c_layout(case,case_dir):
    tools=Path('tmp/ct-semantic-vm-2026-11-18')
    cc=tools/'cross/riscv32im-linux-x86_64/bin/riscv32-unknown-elf-gcc'
    objcopy=cc.with_name('riscv32-unknown-elf-objcopy')
    include=tools/('translated' if case=='sabre' else 'prepared-sumdb/objects')
    tag=case_dir/'abi.c'
    fields=['w2c_g0','w2c_g1','w2c_g2','w2c_g3','w2c_g4','w2c_g5','w2c_g6','w2c_g7','w2c_memory','w2c_memory.pages','w2c_memory.max_pages',
            'w2c_memory.size','w2c_memory.is64','w2c_T0','w2c_T0.max_size','w2c_T0.size']
    tag.write_text('#include <stddef.h>\n#include "ctmap.h"\nconst unsigned offsets[]={'+','.join('offsetof(w2c_ctmap,'+k+')'for k in fields)+',sizeof(w2c_ctmap)};\n')
    subprocess.run([cc,'-Os','-march=rv32im','-mabi=ilp32','-I',include,'-DWASM_RT_MEMCHECK_SIGNAL_HANDLER=0','-c',tag,'-o',case_dir/'abi.o'],check=True,capture_output=True)
    subprocess.run([objcopy,'-O','binary','-j','.srodata','-j','.rodata',case_dir/'abi.o',case_dir/'abi.bin'],capture_output=True,check=True)
    b=(case_dir/'abi.bin').read_bytes();vals=[int.from_bytes(b[i:i+4],'little') for i in range(0,len(b),4)]
    assert vals==[4,8,16,24,32,40,48,56,64,72,80,88,96,104,108,112,120],vals
    return dict(zip([*fields,'sizeof'],vals,strict=True))


def typed_edits(wire):
    r=Reader(wire);word=lambda n:int.from_bytes(r.take(n),'little');r.take(32);n=word(8);out=[]
    for _ in range(n):
        i,tag=word(4),word(4);size=0
        if tag==1:size=5*word(8);r.take(size)
        elif tag==2:size=word(8);r.take(size)
        else:assert tag==0
        out.append((i,size))
    return out


def check(case,c,n):
    root=service.ROOT;seed=root/(case+str(c)+'-seed');inputs=root/(case+'-'+str(c)+'-'+str(n)+'-full')
    pos=root/(case+'-'+str(c)+'-'+str(n)+'-endorsed');out=root/(case+'-faults');out.mkdir(exist_ok=True)
    qwire=(inputs/'request').read_bytes();q=read_questions(codec.decode(qwire));meta=json.loads((inputs/'producer.json').read_bytes())
    best=(pos/'endorsed.wire').read_bytes();obj=split.decode(best) if best.startswith(split.TAG) else decode(best)
    trust,program,wasm,notes=service.locations(case);fd=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
    mapping=c_layout(case,out)
    unstripped=program.parent/'checkpoint-fork.elf'
    with TemporaryDirectory() as tmp:
        packed=subprocess.check_output([fd,'pack',unstripped,Path(tmp)/'unstripped.bin'],text=True).strip()
    assert packed==trust.raw_image.hex(),(packed,trust.raw_image.hex())
    syms=subprocess.check_output(['nm','-n',unstripped],text=True)
    wanted={'module','ct_wasm_seed','table_space','input_pointer','open_stdio','initialized','LOG_FRAME_ACTIVE'}
    symbols={name:int(addr,16) for line in syms.splitlines() if len(f:=line.split())==3 for addr,_,name in [f] if name in wanted}
    expected=({'module':0x45ac008,'ct_wasm_seed':0x5ac000,'table_space':0x45ac080,'input_pointer':0x5aa3b0,'open_stdio':0x5aa3a8,
               'initialized':0x5aa3ac,'LOG_FRAME_ACTIVE':0x45ac000} if case=='sabre' else
              {'module':0x464e008,'ct_wasm_seed':0x64e000,'table_space':0x464e080,'input_pointer':0x64c580,'open_stdio':0x64c578,
               'initialized':0x64c57c,'LOG_FRAME_ACTIVE':0x464e000})
    assert symbols==expected
    results={}
    def invalid(label,packet,request=qwire):
        wire=out/(label+'.wire');wire.write_bytes(codec.encode(packet)[0])
        req=out/(label+'.req');req.write_bytes(request)
        run=detached(case,'endorsed',req,wire,meta['dates'],out/(label+'.json'))
        assert run.returncode!=0,(label,'invalid source accepted')
        results[label]=dict(code=run.returncode,message=run.stderr.decode().strip().splitlines()[-1])
    for label,idx in [('actual-seed-receipt',1),('sparse-attachment',2)]:
        x=deepcopy(obj);v=bytearray(x[idx]);v[len(v)//2]^=1;x[idx]=bytes(v);invalid(label,x)
    if type(obj[4]) is list and obj[4][0]==b'LSrank01':
        x=deepcopy(obj);r=x[4][3];v=bytearray(r[3]);v[-1]^=1;r[3]=bytes(v);invalid('old-query-disclosure',x)
    x=deepcopy(obj)
    if case=='sabre':x[10][0][1]+=1
    else:
        v=bytearray(x[10][0]);v[-6]=ord('C') if v[-6]!=ord('C') else ord('D');x[10][0]=bytes(v)
    invalid('signed-origin',x)
    for field,axis,target,label in [(7,0,1,'old-real-BI'),(7,0,len(meta['dates']),'late-canonical-BI'),(2,1,n-1,'unissued-raw')]:
        qs=deepcopy(q)
        for row in qs:
            if row[axis]==target:row[field]=bytes((row[field][0]^1,))+row[field][1:]
        invalid(label,obj,codec.encode(pack_questions(qs))[0])
    # An authentic Merkle hash may stand for an unread page only. Remove one required changed Wasm page
    # for which the literal original patch is more expensive than an opaque digest.
    with TemporaryDirectory() as tmp:
        hole=Path(tmp)
        for name in ['memory.delta','single-prefix.bin']:(hole/name).symlink_to((seed/name).resolve())
        needed=set(json.loads((root/(case+str(c))/'needed-pages.json').read_bytes()))
        pages=json.loads((root/(case+str(c))/'state.json').read_bytes())['linear_bytes']//1024
        base=symbols['ct_wasm_seed']//1024
        i,charge=max(((i,k)for i,k in typed_edits((seed/'memory.delta').read_bytes()) if base<=i<base+pages),key=lambda v:v[1])
        assert i in needed and charge>36
        needed.remove(i);(hole/'subset.json').write_text(json.dumps(sorted(needed)))
        subprocess.run([service.NATIVE,'prepare-sparse',trust.raw_image.hex(),program,hole,hole/'subset.json'],capture_output=True,check=True)
        trial=subprocess.run([service.NATIVE,'sparse',trust.raw_image.hex(),program,hole,hole/'state'],capture_output=True)
        assert trial.returncode!=0
        results['authentic-but-unavailable-required-page']=dict(code=trial.returncode,message=trial.stderr.decode().strip().splitlines()[-1])
    report=dict(case=case,source=packed,original_wasm_sha=sha256(wasm.read_bytes()).hexdigest(),offsets=mapping,symbols=symbols,
                wrong_receipt_and_scratch=results,native_needed_but_unopened=i,actual_same_root=True)
    (out/'verified.json').write_text(json.dumps(report,indent=2)+'\n');print(case,len(results),'rejected original counterexamples',flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('c',type=int);p.add_argument('n',type=int)
    a=p.parse_args();check(a.case,a.c,a.n)
