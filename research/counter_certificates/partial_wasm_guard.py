"""Build a verifier-derived Wasm memory observer and decode the original policy's output tape."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import pack,unpack
import re
import subprocess
import sys

from check_shared_window_genesis import config
from ct_semantic_index import key_bytes
from packed_digit_runs import require

ROOT=Path('tmp/partial-raw-source-2026-11-23')
TOOLS=Path(__file__).resolve().parent/'ct_semantic_vm'/'mapper'


def replace_once(s,old,new):
    require(s.count(old)==1,'unexpected Wasm translation or host template: '+old[:65])
    return s.replace(old,new)


def build(case,workers=4,*,sparse=False):
    _,trust,_,wasm,_,_=config(case)
    return build_module(wasm,trust.policy,ROOT/case/('guard-sparse' if sparse else 'guard'),workers)


def build_module(wasm,expected,folder,workers=4):
    from importlib.util import module_from_spec,spec_from_file_location
    spec=spec_from_file_location('ct_native_builder',TOOLS/'build.py')
    builder=module_from_spec(spec);spec.loader.exec_module(builder)
    require(sha256(wasm.read_bytes()).digest()==expected,'different installed Wasm')
    require(sys.byteorder=='little' and subprocess.check_output(['wasm2c','--version'],text=True).strip()=='1.0.34',
            'unrecognized Wasm translation profile')
    folder.mkdir(parents=True,exist_ok=True)
    capacity=builder.module_shape(wasm)
    structure=subprocess.check_output(['wasm-objdump','-x',wasm],text=True)
    require('Memory[1]:' in structure and 'memory[0] pages: initial=' in structure,
            'byte observer requires one local Wasm32 memory')
    subprocess.run(['wasm2c','--no-debug-names','-n','ctmap','--num-outputs','8',wasm,'-o',folder/'ctmap.c'],check=True)
    header=folder/'ctmap-impl.h'
    text=header.read_text();original=sha256(header.read_bytes()).hexdigest()
    replacements=[
        ('wasm_rt_memcpy(&result, &mem->data[addr], sizeof(t1));','ct_guard_read(addr,sizeof(t1)); wasm_rt_memcpy(&result, &mem->data[addr], sizeof(t1));'),
        ('wasm_rt_memcpy(&mem->data[addr], &wrapped, sizeof(t1));','ct_guard_clear(addr,sizeof(t1)); wasm_rt_memcpy(&mem->data[addr], &wrapped, sizeof(t1));'),
        ('memset(mem->data + d, val, n);','ct_guard_clear(d,n); memset(mem->data + d, val, n);'),
        ('memmove(dest->data + dest_addr, src->data + src_addr, n);','ct_guard_move(dest->data,dest_addr,src_addr,n);'),
        ('load_data(&(m.data[o]), i, s);','ct_guard_clear(o,s); load_data(&(m.data[o]), i, s);')]
    for before,after in replacements:text=replace_once(text,before,after)
    header.write_text('#include "partial_guard.h"\n'+text)
    files=sorted(folder.glob('ctmap_*.c'))
    require(len(files)==8,'unrecognized generated units')
    for f in files:
        generated=f.read_text()
        # The pinned single-memory programs access linear memory through the templates above.
        plain=generated.replace('w2c_T0.data','funcrefs')
        require(re.search(r'(?:\.data\b|->data\b)',plain) is None,'uncovered direct linear-memory access')
    bridge=(TOOLS/'bridge.c').read_text()
    bridge=replace_once(bridge,'return m->data + offset;','if (ct_guard_in_call) ct_guard_read(offset,length);\n    return m->data + offset;')
    bridge=replace_once(bridge,'if (length) memcpy(buf+12,raw,length);','ct_guard_payload(buf+12,raw,length);')
    bridge=replace_once(bridge,'uint64_t packed = w2c_ctmap_map_bundle','ct_guard_ingest(input_pointer,length);\n    ct_guard_in_call=1;\n    uint64_t packed = w2c_ctmap_map_bundle')
    bridge=replace_once(bridge,'uint32_t ptr = packed >> 32','ct_guard_in_call=0;\n    uint32_t ptr = packed >> 32')
    bridge=replace_once(bridge,'*output = span(&host,ptr,size);','ct_guard_read(ptr,size);\n    *output = span(&host,ptr,size);')
    (folder/'bridge.c').write_text('#include "partial_guard.h"\n'+bridge)
    # No SIMD, atomics or indirect memory builtins outside the instrumented scalar subset.
    disasm=subprocess.check_output(['wasm-objdump','-d',wasm],text=True)
    bad=re.search(r'\|\s*(?:v128\.|[if][0-9]+x[0-9]+\.|[a-z0-9.]*atomic\b|memory\.discard)',disasm)
    require(not bad,'unsupported Wasm memory operation')
    flags=['-O1','-w','-fno-strict-aliasing','-DWASM_RT_USE_MMAP=0','-DWASM_RT_USE_STACK_DEPTH_COUNT=0',
           f'-DCT_TABLE_CAPACITY={capacity}','-I',str(folder),'-I',str(TOOLS)]
    def compile_c(src):
        obj=folder/(src.stem+'.o')
        subprocess.run(['gcc',*flags,'-c',src,'-o',obj],check=True)
        return obj
    with ThreadPoolExecutor(max_workers=workers) as pool:
        objs=list(pool.map(compile_c,[*files,folder/'bridge.c',TOOLS/'partial_guard.c']))
    binary=folder/'check'
    sparse=folder/'interval-shadow.o'
    subprocess.run(['c++','-std=c++17','-O2','-c',TOOLS/'interval_shadow.cpp','-o',sparse],check=True)
    subprocess.run(['c++',*objs,sparse,'-lm','-o',binary],check=True)
    record=dict(policy=expected.hex(),wabt='1.0.34',template=original,sha256=sha256(binary.read_bytes()).hexdigest())
    (folder/'profile.json').write_text(json.dumps(record,indent=2)+'\n')
    return binary


def evaluate(binary,rows,masks=None,*,final_state=False):
    total=sum(map(len,rows))
    require(len(rows)<1<<28 and total<1<<29 and (masks is None or len(masks)==len(rows)),'invalid guard tape size')
    data=BytesIO();data.write(pack('<II',len(rows),total))
    for i,row in enumerate(rows):
        data.write(pack('<I',len(row)));data.write(row)
        if masks is not None:
            mask=masks[i]
            require(len(mask)==(len(row)+64)//64 and all(x in (0,1) for x in mask),'bad raw observation mask')
            data.write(bytes(mask))
    mode=('check' if masks is not None else 'profile')+('-final' if final_state else '')
    return _run(binary,data.getvalue(),mode,len(rows),(total+7)//8 if masks is None else 0)


def sparse_evaluate(binary,frames,*,final_state=False):
    total=sum(n for n,_ in frames)
    require(total<1<<29 and len(frames)<1<<28,'unsupported sparse source extent')
    data=BytesIO();data.write(pack('<II',len(frames),total))
    for n,chunks in frames:
        data.write(pack('<II',n,len(chunks)))
        for start,chunk in chunks:data.write(pack('<II',start,len(chunk)));data.write(chunk)
    return _run(binary,data.getvalue(),'sparse-final' if final_state else 'sparse',len(frames),0)[0]


def _run(binary,data,mode,count,observation_size):
    p=subprocess.run([binary,mode],input=data,capture_output=True)
    require(p.returncode==0,'raw-dependent mapper observation: '+p.stderr.decode().strip())
    result=BytesIO(p.stdout);labels=[]
    def word(f):
        v=f.read(4);require(len(v)==4,'truncated mapper word')
        return unpack('<I',v)[0]
    for _ in range(count):
        size=word(result);packet=result.read(size)
        require(8<=size<=4<<20 and len(packet)==size,'incorrect original mapper result size')
        body=BytesIO(packet)
        require(word(body)==1,'different mapper output ABI')
        amount=word(body);require(amount<=(size-8)//5,'incorrect original mapper output count')
        keys=[]
        for _ in range(amount):
            length=word(body);require(1<=length<=1024,'incorrect original key size')
            name=body.read(length);require(len(name)==length,'truncated original key')
            keys.append(name)
        require(all(key_bytes(k) for k in keys) and not body.read(1),'invalid mapper labels')
        labels.append(set(keys))
    seen=result.read()
    require(len(seen)==observation_size,'wrong profile result length')
    return labels,seen


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));p.add_argument('--workers',type=int,default=4)
    p.add_argument('--sparse',action='store_true')
    a=p.parse_args();print(build(a.case,a.workers,sparse=a.sparse))
