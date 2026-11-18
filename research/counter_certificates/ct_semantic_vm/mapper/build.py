"""Translate the pinned CT WASM and build the native check or RV32IM guest archive."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import re
import shutil
import subprocess

MODULE = 'e773dff5876963a255a19c4023e7fa396a24aaf5a237a6f014943f03ac877c36'
HERE = Path(__file__).resolve().parent


def module_shape(wasm):
    info=subprocess.check_output(['wasm-objdump','-x',wasm],text=True)
    tables=re.findall(r'^ - table\[\d+\] type=funcref initial=(\d+)',info,re.M)
    globals_=re.findall(r'^ - global\[(\d+)\] (i32|i64) mutable=1',info,re.M)
    types=['i32',*(['i64']*6),'i32']
    if len(tables)!=1 or globals_!=[(str(i),v) for i,v in enumerate(types)]:
        raise ValueError('the translated Go profile requires its fixed global layout and one function table')
    return int(tables[0])


def build(wasm, out, cc, ar, header, native, workers, expected):
    if sha256(wasm.read_bytes()).hexdigest() != expected:
        raise ValueError('mapper bytes do not match the pinned CT WASM')
    version = subprocess.check_output(['wasm2c','--version'],text=True).strip()
    if version != '1.0.34':
        raise ValueError('this reproducible image uses WABT 1.0.34')
    out.mkdir(parents=True,exist_ok=True)
    for name in ('wasm-rt.h','wasm-rt-exceptions.h'):
        shutil.copyfile(header/name,out/name)
    subprocess.run(['wasm2c','--no-debug-names','-n','ctmap','--num-outputs','8',wasm,
                    '-o',out/'ctmap.c'],check=True)
    flags = ['-O1'] if native else ['-march=rv32im','-mabi=ilp32','-Os','-ffunction-sections','-fdata-sections']
    flags.append(f'-DCT_TABLE_CAPACITY={module_shape(wasm)}')
    flags += ['-fno-strict-aliasing','-DWASM_RT_USE_MMAP=0','-DWASM_RT_USE_STACK_DEPTH_COUNT=0','-I',str(out)]
    def compile_one(source):
        result = out/(source.stem+'.o')
        subprocess.run([cc,*flags,'-w','-c',source,'-o',result],check=True)
        return result
    with ThreadPoolExecutor(max_workers=workers) as pool:
        objects = list(pool.map(compile_one,[*sorted(out.glob('ctmap_*.c')),HERE/'bridge.c']))
    if native:
        subprocess.run([cc,*flags,HERE/'native_check.c',*objects,'-lm','-o',out/'mapper-native'],check=True)
    else:
        subprocess.run([ar,'rcsD',out/'libctmapper.a',*objects],check=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('wasm',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--cc',required=True,help='native C compiler or RISC Zero RV32IM GCC')
    parser.add_argument('--ar',default='ar')
    parser.add_argument('--header-dir',type=Path,default=Path('/usr/include'))
    parser.add_argument('--native',action='store_true')
    parser.add_argument('--expected-sha',default=MODULE,help='policy WASM digest pinned by the caller')
    parser.add_argument('--jobs',type=int,default=4)
    options=parser.parse_args()
    build(options.wasm.resolve(),options.output.resolve(),options.cc,options.ar,options.header_dir,
          options.native,options.jobs,options.expected_sha)
