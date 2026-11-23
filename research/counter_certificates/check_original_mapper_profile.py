"""Measure the original RISC-V cost of the Wasm search primitive before estimating savings inside a proof."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess

from build_raw_gap_guest import HOST,ROOT,SDK


def measure():
    home=Path('tmp/streaming-source-2026-11-19')
    p=home/'go-class/checkpoint_classes.bin';data=home/'go-0-16/source.input'
    target=ROOT/'rv-profile';target.mkdir(parents=True,exist_ok=True)
    sample=(target/'go16.pb').resolve()
    env=dict(os.environ,RISC0_PPROF_OUT=str(sample),RISC0_SERVER_PATH=str(SDK/'sdk/r0vm'))
    env.pop('RISC0_DEV_MODE',None)
    run=subprocess.run([HOST,'execute',p,data,target/'go16.journal'],env=env,check=True,capture_output=True,text=True)
    assert (target/'go16.journal').read_bytes()==(home/'go-0-16/source.expected').read_bytes()
    pprof=Path('/usr/local/go/bin/go')
    report=subprocess.check_output([pprof,'tool','pprof','-top','-nodefraction=0',sample],text=True,stderr=subprocess.DEVNULL)
    total=int(re.search(r'of (\d+) total',report)[1])
    rows={}
    for fn in ('w2c_ctmap_f131','w2c_ctmap_f1778','w2c_ctmap_f1794','w2c_ctmap_f1832','memcpy'):
        line=next(s for s in report.splitlines() if s.split()[-1:]==[fn])
        nums=line.split();rows[fn]=dict(flat=int(nums[0]),inclusive=int(nums[3]))
    out=dict(journal=sha256((target/'go16.journal').read_bytes()).hexdigest(),native=run.stdout.strip(),
             profile_denominator=total,functions=rows)
    (target/'summary.json').write_text(json.dumps(out,indent=2)+'\n')
    print(out,flush=True)


if __name__=='__main__':measure()
