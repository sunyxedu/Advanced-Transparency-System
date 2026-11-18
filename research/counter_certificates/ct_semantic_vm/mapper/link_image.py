"""Link the publicly reconstructed CT mapper snapshot and unchanged compiled Wasm functions."""

import argparse
import json
from pathlib import Path
import subprocess

from build import HERE


def link(generated, objects, snapshot, cc, ar):
    table=json.loads((snapshot/'snapshot.json').read_bytes()).get('table_capacity',5793)
    flags=[f'-DCT_TABLE_CAPACITY={table}','-march=rv32im','-mabi=ilp32','-Os','-ffunction-sections','-fdata-sections','-fno-strict-aliasing',
           '-DWASM_RT_USE_MMAP=0','-DWASM_RT_USE_STACK_DEPTH_COUNT=0','-DCT_SNAPSHOT',
           '-I',str(snapshot),'-I',str(generated),'-I',str(objects)]
    # WABT's own headers are copied beside generated code by build.py.
    for source in (snapshot/'ctmap_0.c',HERE/'bridge.c',snapshot/'seed.S'):
        subprocess.run([cc,*flags,'-w','-c',source,'-o',snapshot/(source.stem+'.o')],cwd=snapshot,check=True)
    archive=snapshot/'libctmapper.a'
    temporary=snapshot/'new-ctmapper.a'
    temporary.unlink(missing_ok=True)
    subprocess.run([ar,'rcsD',temporary,snapshot/'ctmap_0.o',*(objects/f'ctmap_{i}.o' for i in range(1,8)),
                    snapshot/'bridge.o',snapshot/'seed.o'],check=True)
    temporary.replace(archive)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in ('generated','objects','snapshot'):
        p.add_argument(name,type=Path)
    p.add_argument('--cc',required=True)
    p.add_argument('--ar',required=True)
    a=p.parse_args()
    link(a.generated.resolve(),a.objects.resolve(),a.snapshot.resolve(),a.cc,a.ar)
