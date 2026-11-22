"""Reconstruct large history in a new receiver working directory with only transport, an incomplete local cache and public assets."""

import argparse,json,subprocess,sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from bench_temporal_native_source import inputs
from check_shared_window_genesis import config
import external_prefix_caps as caps
from prefix_moment_archive import ROOT,LIB


def run(kind,client):
    dates,_,q,g=inputs('large',kind,'archive')
    h=ROOT/'large-public';s,_,_,wasm,vm,go=config('go')
    assert caps.decode((h/'calendar').read_bytes())==list(dates)
    with TemporaryDirectory() as folder:
        tmp=Path(folder)
        for f in [LIB,s/'trust',wasm,vm,go]:
            a=tmp/f;a.parent.mkdir(exist_ok=True,parents=True);a.symlink_to(f.resolve())
        cmd=[sys.executable,Path(__file__).with_name('public_repair_receiver.py').resolve(),'go',kind,q.resolve(),
             (h/(kind+'.public')).resolve(),(h/(str(client)+'.cache')).resolve(),'--calendar',(h/'calendar').resolve(),'--errors','1']
        res=subprocess.run(cmd,cwd=tmp,check=True,capture_output=True);assert res.stdout==g.read_bytes()
    rep=dict(role=kind,cache=client,answers=len(caps.decode(res.stdout)),sha256=sha256(res.stdout).hexdigest(),
        packet_sha256=sha256((h/(kind+'.public')).read_bytes()).hexdigest(),program=sha256(wasm.read_bytes()).hexdigest())
    (h/(kind+'-detached-'+str(client)+'.json')).write_text(json.dumps(rep,indent=2,sort_keys=True)+'\n')
    print(rep['sha256'])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('kind');p.add_argument('client',type=int)
    a=p.parse_args();run(a.kind,a.client)
