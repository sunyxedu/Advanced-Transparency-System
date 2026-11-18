"""Freeze only deterministic WASM initialization into the measured guest's ELF image."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile
from build import MODULE, HERE, module_shape


def leb(value):
    out=bytearray()
    while value>=128:
        out.append(128 | (value & 127))
        value>>=7
    out.append(value)
    return bytes(out)


def unsigned(data, at):
    value=0
    for shift in range(0,35,7):
        byte=data[at]
        at+=1
        value|=(byte&127)<<shift
        if byte<128:
            return value,at
    raise ValueError('invalid Wasm section length')


def inspection_module(data,expected):
    if sha256(data).hexdigest()!=expected:
        raise ValueError('unexpected CT WASM artifact')
    result=bytearray(data[:8])
    at=8
    changed=0
    while at<len(data):
        kind=data[at]
        size,start=unsigned(data,at+1)
        end=start+size
        payload=data[start:end]
        if kind==7:
            n,body=unsigned(payload,0)
            extra=[(f'__ct_g{i}'.encode(),3,i) for i in range(8)]
            payload=leb(n+len(extra))+payload[body:]+b''.join(leb(len(name))+name+bytes([k])+leb(i)
                                                               for name,k,i in extra)
            changed+=1
        result.extend(bytes([kind])+leb(len(payload))+payload)
        at=end
    if changed!=1 or at!=len(data):
        raise ValueError('invalid module export table')
    return result


def prepare(wasm, generated, upstream, out, go, stage, expected):
    out.mkdir(parents=True,exist_ok=True)
    observed=out/'inspect.wasm'
    observed.write_bytes(inspection_module(wasm.read_bytes(),expected))
    # Reinstantiation recreates the original function pointers. The pinned
    # module has no run-time mutation of its function table or passive segments.
    forbidden=re.compile(rb'\|\s*(table\.(set|grow|fill|copy|init)|elem\.drop|data\.drop|memory\.init)\b')
    with subprocess.Popen(['wasm-objdump','-d',wasm],stdout=subprocess.PIPE) as proc:
        if any(forbidden.search(line) for line in proc.stdout):
            proc.terminate()
            raise ValueError('mutable table or segment requires an additional initialized-state field')
        if proc.wait():
            raise RuntimeError('could not inspect the pinned module')
    with tempfile.TemporaryDirectory() as scratch:
        program=Path(scratch)/'snapshot.go'
        program.write_bytes((HERE/'snapshot.go.in').read_bytes())
        raw=out/'wasm-memory.bin'
        metadata=json.loads(subprocess.check_output([go,'run',program,observed,raw,stage],cwd=upstream))
    memory=raw.read_bytes()
    if len(memory)!=metadata['Pages']*65536 or not 0<metadata['Pages']<=1024:
        raise ValueError('inconsistent deterministic memory snapshot')
    seed=out/'memory-prefix.bin'
    seed.write_bytes(memory.rstrip(b'\x00'))
    metadata.update(module_sha256=expected,table_capacity=module_shape(wasm),phase=stage, memory_sha256=sha256(memory).hexdigest(), seed_bytes=seed.stat().st_size)
    (out/'snapshot.json').write_text(json.dumps(metadata,sort_keys=True)+'\n')
    values=metadata['Globals']
    definitions=[f"#define CT_BOOT_READY {int(stage=='ready')}",f"#define CT_INPUT_PTR {metadata['Input']}u",
                 f"#define CT_OPEN_FDS {metadata['Open']}u",f"#define CT_PAGES {metadata['Pages']}u"]
    definitions.extend(f'#define CT_G{i} {v}ull' for i,v in enumerate(values))
    (out/'ct_snapshot.h').write_text('\n'.join(definitions)+'\n')
    (out/'seed.S').write_text('.section .ct_wasm_seed,"aw",@progbits\n.balign 16\n.global ct_wasm_seed\n'
                              'ct_wasm_seed:\n.incbin "memory-prefix.bin"\n')
    (out/'ct-memory.ld').write_text('SECTIONS {\n'
        '  .ct_wasm_image : ALIGN(4096) { KEEP(*(.ct_wasm_seed)) }\n'
        '  .ct_wasm_tail (NOLOAD) : { . += 0x04000000 - SIZEOF(.ct_wasm_image); }\n'
        '} INSERT BEFORE .bss;\n')
    original=(generated/'ctmap_0.c').read_text()
    pattern=r'static void init_memories\(w2c_ctmap\* instance\) \{.*?\n\}'
    replacement=('extern void ct_seed_memory(wasm_rt_memory_t*);\n'
                 'static void init_memories(w2c_ctmap* instance) { ct_seed_memory(&instance->w2c_memory);\n}')
    patched,changes=re.subn(pattern,replacement,original,flags=re.DOTALL)
    if changes!=1:
        raise ValueError('unexpected wasm2c initialization layout')
    (out/'ctmap_0.c').write_text(patched)
    return metadata


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for field in ('wasm','generated','upstream','output'):
        parser.add_argument(field,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--expected-sha',default=MODULE)
    parser.add_argument('--phase',choices=['before','ready'],default='ready')
    args=parser.parse_args()
    print(json.dumps(prepare(args.wasm.resolve(),args.generated.resolve(),args.upstream.resolve(),
                             args.output.resolve(),args.go,args.phase,args.expected_sha),sort_keys=True))
