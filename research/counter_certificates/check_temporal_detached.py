"""Verify delivered output digests with only the sender's packet and four installed public files in the working directory."""

import argparse,json,subprocess,sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from bench_temporal_native_source import ROOT,inputs
from check_shared_window_genesis import config
import external_prefix_caps as caps


def verify(a):
    calendar,wire,request,gold=inputs(a.case,a.role,a.cohort)
    case='go' if a.case=='large' else a.case
    store,_,_,wasm,reader,go=config(case)
    files={store/'trust',wasm,reader,go}
    if a.mode=='lattice':
        from lattice_reorder_control import LIB
        files.add(LIB)
    with TemporaryDirectory() as d:
        dst=Path(d)
        for f in files:
            dest=dst/f;dest.parent.mkdir(parents=True,exist_ok=True);dest.symlink_to(f.resolve())
        (dst/'calendar').write_bytes(caps.encode(list(calendar)))
        cmd=[sys.executable,Path(__file__).with_name('temporal_isolated_receiver.py').resolve(),case,a.role,
             'calendar',request.resolve(),wire.resolve(),'--mode',a.mode,'--lanes',str(a.lanes),'--slots',str(a.slots)]
        if a.mode!='local':
            advice=ROOT/(a.case+'-'+a.role+'-'+a.cohort+'-'+a.mode+str(a.lanes)+(('-s'+str(a.slots)) if a.mode=='budget' else '')+'.reorder')
            cmd.extend(['--advice',advice.resolve()])
        else:cmd[cmd.index('--mode')+1]='sha'
        result=subprocess.run(cmd,cwd=d,check=True,capture_output=True)
        checked=result.stdout;assert checked==gold.read_bytes()
    report=dict(calendar=len(calendar),original_signed_packet=sha256(wire.read_bytes()).hexdigest(),
        checked_response=sha256(checked).hexdigest(),original_input_bytes=wire.stat().st_size,
        advice_bytes=advice.stat().st_size if a.mode!='local' else 0,
        installed={str(v):sha256(v.read_bytes()).hexdigest() for v in files})
    dest=ROOT/('isolated-'+a.case+'-'+a.role+'-'+a.cohort+'-'+a.mode+str(a.lanes)+(('-s'+str(a.slots)) if a.mode=='budget' else '')+'.json')
    dest.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(report['checked_response'])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('role');p.add_argument('cohort');p.add_argument('mode')
    p.add_argument('--lanes',type=int,default=16);p.add_argument('--slots',type=int,default=4096)
    verify(p.parse_args())
