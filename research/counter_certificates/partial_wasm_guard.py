"""Build a verifier-derived Wasm memory observer and decode the original policy's output tape."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import pack,unpack
import re
import shutil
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


def build(case,workers=4):
    from importlib.util import module_from_spec,spec_from_file_location
    spec=spec_from_file_location('ct_native_builder',TOOLS/'build.py')
    builder=module_from_spec(spec);spec.loader.exec_module(builder)
    _,trust,_,wasm,_,_=config(case)
    require(sha256(wasm.read_bytes()).digest()==trust.policy,'different installed Wasm')
    require(sys.byteorder=='little' and subprocess.check_output(['wasm2c','--version'],text=True).strip()=='1.0.34',
            'unrecognized Wasm translation profile')
    folder=ROOT/case/'guard';folder.mkdir(parents=True,exist_ok=True)
    capacity=builder.module_shape(wasm)
    subprocess.run(['wasm2c','--no-debug-names','-n','ctmap','--num-outputs','8',wasm,'-o',folder/'ctmap.c'],check=True)
    header=folder/'ctmap-impl.h'
    text=header.read_text();original=sha256(header.read_bytes()).hexdigest()
    replacements=[
        ('wasm_rt_memcpy(&result, &mem->data[addr], sizeof(t1));','ct_guard_read(addr,sizeof(t1)); wasm_rt_memcpy(&result, &mem->data[addr], sizeof(t1));'),
        ('wasm_rt_memcpy(&mem->data[addr], &wrapped, sizeof(t1));','ct_guard_clear(addr,sizeof(t1)); wasm_rt_memcpy(&mem->data[addr], &wrapped, sizeof(t1));'),
        ('memset(mem->data + d, val, n);','ct_guard_clear(d,n); memset(mem->data + d, val, n);'),
        ('memmove(dest->data + dest_addr, src->data + src_addr, n);','ct_guard_copy(dest_addr,src_addr,n); memmove(dest->data + dest_addr, src->data + src_addr, n);'),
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
    subprocess.run(['gcc',*objs,'-lm','-o',binary],check=True)
    record=dict(policy=trust.policy.hex(),wabt='1.0.34',template=original,sha256=sha256(binary.read_bytes()).hexdigest())
    (folder/'profile.json').write_text(json.dumps(record,indent=2)+'\n')
    return binary


def evaluate(binary,rows,masks=None):
    total=sum(map(len,rows))
    require(len(rows)<1<<28 and total<1<<29 and (masks is None or len(masks)==len(rows)),'invalid guard tape size')
    data=BytesIO();data.write(pack('<II',len(rows),total))
    for i,row in enumerate(rows):
        data.write(pack('<I',len(row)));data.write(row)
        if masks is not None:
            mask=masks[i]
            require(len(mask)==(len(row)+64)//64 and all(x in (0,1) for x in mask),'bad raw observation mask')
            data.write(bytes(mask))
    p=subprocess.run([binary,'check' if masks is not None else 'profile'],input=data.getvalue(),capture_output=True)
    require(p.returncode==0,'raw-dependent mapper observation: '+p.stderr.decode().strip())
    result=BytesIO(p.stdout);labels=[]
    def word(f):
        v=f.read(4);require(len(v)==4,'truncated mapper word')
        return unpack('<I',v)[0]
    for _ in rows:
        body=BytesIO(result.read(word(result)))
        require(word(body)==1,'different mapper output ABI')
        keys=[body.read(word(body)) for _ in range(word(body))]
        require(all(key_bytes(k) for k in keys) and not body.read(1),'invalid mapper labels')
        labels.append(set(keys))
    seen=result.read()
    require(len(seen)==((total+7)//8 if masks is None else 0),'wrong profile result length')
    return labels,seen


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));p.add_argument('--workers',type=int,default=4)
    a=p.parse_args();print(build(a.case,a.workers))
