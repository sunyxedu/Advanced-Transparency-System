"""Fetch old and current repair from a q-Pascal-only publisher and give identical data to independent genuine readers."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json,subprocess,sys
from time import perf_counter
from bench_temporal_native_source import inputs
from check_shared_window_genesis import config
import external_prefix_caps as caps
from prefix_moment_archive import LIB,ROOT
from pascal_source_sheets import Blobs
from packed_pascal_source import save,PackedBlobs
from public_repair_service import sheet_wire,wire,unwire
import shared_window_genesis as genesis


def prepare():
    home=ROOT/'large-public';common=unwire((home/'ordinary.public').read_bytes())
    _,source,_,_=inputs('large','ordinary','archive')
    dates=common[5];n=dates[-1];_,rows,_=genesis.unpack(source.read_bytes(),n)
    start=perf_counter();b=Blobs(rows);generated=perf_counter()-start;packfile=home/'all-pascal.cells'
    save(b,packfile);del b
    meta=json.loads((home/'family.json').read_bytes())
    with PackedBlobs(packfile) as archive:
        table=archive.sheet(n,location=3,lanes=5,payload=meta['common_payload'])
        for kind in ('ordinary','grouped'):
            obj=unwire((home/(kind+'.public')).read_bytes());obj[-1]=sheet_wire(n,table)
            public=wire(obj);(home/(kind+'.qpascal')).write_bytes(public)
        report=dict(n=n,flat_entries=archive.offsets[n],pascal_only_bytes=packfile.stat().st_size,
                    offline_build_seconds=generated,opened_field_words=15+meta['common_payload'],
                    extra_offset_words=1,delivered_raw_field_reads=0,public_bytes=len(public))
    (home/'large-pascal.json').write_text(json.dumps(report,indent=2)+'\n')
    print(report)


def verify(kind,client):
    dates,_,q,g=inputs('large',kind,'archive');h=ROOT/'large-public';s,_,_,wasm,vm,go=config('go')
    with TemporaryDirectory() as folder:
        tmp=Path(folder)
        for f in (LIB,s/'trust',wasm,vm,go):
            link=tmp/f;link.parent.mkdir(parents=True,exist_ok=True);link.symlink_to(f.resolve())
        cmd=[sys.executable,Path(__file__).with_name('public_repair_receiver.py').resolve(),'go',kind,q.resolve(),
             (h/(kind+'.qpascal')).resolve(),(h/(str(client)+'.cache')).resolve(),'--calendar',(h/'calendar').resolve(),'--errors','1']
        start=perf_counter();v=subprocess.run(cmd,cwd=tmp,check=True,capture_output=True);secs=perf_counter()-start
    assert v.stdout==g.read_bytes()
    r=dict(client=client,kind=kind,seconds=secs,answer=sha256(v.stdout).hexdigest(),asks=len(caps.decode(v.stdout)),
           public=sha256((h/(kind+'.qpascal')).read_bytes()).hexdigest())
    (h/(kind+'-pascal-'+str(client)+'.json')).write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
    print(r)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('prepare','verify'));p.add_argument('kind',nargs='?',default='ordinary')
    p.add_argument('--client',type=int,default=0);a=p.parse_args()
    if a.action=='prepare':prepare()
    else:verify(a.kind,a.client)
