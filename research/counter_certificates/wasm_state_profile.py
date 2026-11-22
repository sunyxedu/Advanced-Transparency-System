"""Audit observable singleton WASM state and derive a code-identical module with read/write inspection exports."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

from check_shared_window_genesis import config
from packed_digit_runs import require


PIN='28790bca21a6dde587fce9c68d40372e31dff274'
UPSTREAM=Path('tmp/typed-belt-argument-2026-11-18/incubator')
HOST_FILE='vindex/internal/wasmhost/wasm.go'
WASI={'sched_yield','proc_exit','args_get','args_sizes_get','clock_time_get','environ_get','environ_sizes_get',
      'fd_write','random_get','poll_oneoff','fd_close','fd_fdstat_get','fd_fdstat_set_flags','fd_prestat_get','fd_prestat_dir_name'}
MUTATING={'fd_write','fd_close','fd_fdstat_set_flags','poll_oneoff','proc_exit'}
CONTROL={'unreachable','nop','block','loop','if','else','end','br','br_if','br_table','return','call','call_indirect',
         'drop','select','local.get','local.set','local.tee','global.get','global.set','memory.size','memory.grow',
         'memory.copy','memory.fill','table.get','table.size','ref.null','ref.is_null','ref.func'}


def word(raw,at):
    v=0
    for shift in range(0,35,7):
        b=raw[at];at+=1;v|=(b&127)<<shift
        if b<128:return v,at
    raise ValueError('invalid WASM section length')


def leb(n):
    out=bytearray()
    while n>=128:out.append((n&127)|128);n>>=7
    out.append(n);return bytes(out)


def inspected(original,indices):
    require(original[:8]==b'\x00asm\x01\x00\x00\x00','unsupported original WASM profile')
    result=bytearray(original[:8]);pos=8;seen=False
    while pos<len(original):
        start=pos;kind=original[pos];size,begin=word(original,pos+1);pos=begin+size
        require(pos<=len(original),'truncated original WASM section')
        if kind!=7:
            result.extend(original[start:pos]);continue
        require(not seen,'repeated WASM export block');seen=True
        count,entries=word(original,begin)
        rows=bytearray(original[entries:pos])
        for i in indices:
            name=f'__direct_original_g_{i}'.encode();require(name not in rows,'reserved snapshot export in source')
            rows.extend(leb(len(name))+name+b'\x03'+leb(i))
        body=leb(count+len(indices))+rows
        result.extend(b'\x07'+leb(len(body))+body)
    require(seen,'missing original WASM exports')
    return bytes(result)


def audit(wasm,out,policy_id):
    code=wasm.read_bytes();require(sha256(code).hexdigest()==policy_id,'unapproved original WASM code')
    subprocess.run(['wasm-validate',wasm],check=True)
    description=subprocess.check_output(['wasm-objdump','-x',wasm],text=True)
    def sections(name):
        hits=re.findall(r'^'+name+r'\[(\d+)\]:',description,re.M)
        require(len(hits)<=1,'duplicate native WASM section')
        return int(hits[0]) if hits else 0
    imports=re.findall(r'^ - (\w+)\[\d+\][^\n]+ <- ([^\s]+)$',description,re.M)
    require(len(imports)==sections('Import') and all(k=='func' and n.startswith('wasi_snapshot_preview1.') and n.split('.',1)[1] in WASI for k,n in imports),
            'unsupported imported observable state')
    global_types=re.findall(r'^ - global\[(\d+)\] (\w+) mutable=(\d+)',description,re.M)
    require(len(global_types)==sections('Global') and all(t in ('i32','i64','f32','f64') for _,t,_ in global_types),
            'uncovered runtime global type')
    mutable=[(int(i),t) for i,t,m in global_types if m=='1']
    require(all(t in ('i32','i64') for _,t in mutable),'unsupported mutable global type')
    memories=re.findall(r'^ - memory\[(\d+)\] pages: ([^\n]+)$',description,re.M)
    tables=re.findall(r'^ - table\[(\d+)\] type=(\w+) initial=(\d+)',description,re.M)
    require(len(memories)==sections('Memory')==1 and len(tables)==sections('Table') and all(t=='funcref' for _,t,_ in tables)
            and 'shared' not in memories[0][1] and 'i64' not in memories[0][1],
            'expected one unshared local memory and only immutable function tables')
    ops={}
    expression=re.compile(rb'\|\s*([a-z][a-z0-9_.]+)\b')
    with subprocess.Popen(['wasm-objdump','-d',wasm],stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if re.search(rb'\|\s*local\[',line):
                continue
            m=expression.search(line)
            if m:
                op=m[1].decode();ops[op]=ops.get(op,0)+1
                require((op in CONTROL or op.startswith(('i32.','i64.','f32.','f64.'))) and 'atomic' not in op,
                        'uncovered persistent WASM feature: '+op)
        require(proc.wait()==0,'WASM instruction inspection failed')
    require(ops and 'end' in ops,'empty WASM instruction audit')
    ins=inspected(code,[i for i,_ in mutable]);(out/'inspection.wasm').write_bytes(ins)
    subprocess.run(['wasm-validate',out/'inspection.wasm'],check=True)
    report=dict(original=policy_id,observer=sha256(ins).hexdigest(),globals=[i for i,_ in mutable],types=[t for _,t in mutable],
                imports=[n.split('.',1)[1] for _,n in imports],guarded_in_mapper=sorted(MUTATING),memory=memories[0][1],
                fixed_function_tables=tables,instructions=ops,tool=subprocess.check_output(['wasm-objdump','--version'],text=True).strip())
    (out/'profile.json').write_text(json.dumps(report,indent=2)+'\n');return report


def compile_host(out):
    go=shutil.which('go') or '/usr/local/go/bin/go'
    def pinned(path):return subprocess.check_output(['git','-C',UPSTREAM,'show',PIN+':'+path])
    src=pinned(HOST_FILE)
    require(src.count(b'package wasmhost')==1 and src.count(b'bgCtx := context.Background()')==1,'unexpected original runtime')
    observed=src.replace(b'package wasmhost',b'package main').replace(b'bgCtx := context.Background()',b'bgCtx := guardedRuntimeContext(context.Background())')
    code=Path(__file__).with_name('wasm_boundary_reader.go.in').read_bytes()
    bridge=Path(__file__).with_name('wasm_image_handoff.go.in').read_bytes()
    with TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'host.go').write_bytes(observed);(d/'state.go').write_bytes(code);(d/'handoff.go').write_bytes(bridge)
        (d/'go.mod').write_bytes(pinned('go.mod'));(d/'go.sum').write_bytes(pinned('go.sum'))
        subprocess.run([go,'build','-mod=readonly','-trimpath','-buildvcs=false','-o',(out/'reader').resolve(),'.'],cwd=d,
                       env=dict(os.environ,GOWORK='off',GOPROXY='off',GOTOOLCHAIN='go1.27.4'),check=True)
    result=dict(original_host=sha256(src).hexdigest(),instrumented_host=sha256(observed).hexdigest(),
                shim=sha256(code).hexdigest(),native_handoff=sha256(bridge).hexdigest(),compiled=sha256((out/'reader').read_bytes()).hexdigest(),host_revision=PIN)
    (out/'boundary-host.json').write_text(json.dumps(result,indent=2)+'\n')
    return result


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('out',type=Path);cli.add_argument('--build',action='store_true');a=cli.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    if a.build:print(compile_host(a.out))
    else:
        for case in ('sabre','go'):
            _,trust,_,wasm,_,_=config(case);part=a.out/case;part.mkdir(exist_ok=True);print(case,audit(wasm,part,trust.policy.hex())['observer'])
