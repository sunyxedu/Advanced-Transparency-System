"""Compare isolated cold readers for the same nontrivial original Go189 requests and native public pins."""

from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from margin_source import AREA
from time_original_anchor_stock import install


def main():
    area=AREA/'go189/anonymous-windows';result=json.loads((area/'original-direct.json').read_text())
    expected=result['original-margins-direct']['returned'];request=(area/'original-margins-direct.requests').read_bytes()
    core=min(os.sched_getaffinity(0));os.sched_setaffinity(0,{core})
    jobs=[(k,t) for k in result for t in range(5)];Random(8531).shuffle(jobs);out=[]
    script=Path(__file__).with_name('check_anonymous_windows.py').resolve()
    for name,t in jobs:
        with TemporaryDirectory() as directory:
            d=Path(directory);install(d,'go')
            for k in ('final-binary_issuances.id','final-registered_rows.id'):
                file=Path('tmp/horizon-projection-2026-11-21')/k
                (d/file).symlink_to(file.resolve())
            pk=area/(name+'.cold');(d/'packet').write_bytes(pk.read_bytes());(d/'query').write_bytes(request)
            start=perf_counter()
            value=subprocess.check_output([sys.executable,script,'go','189','--read','packet','--requests','query'],
                                          cwd=d,text=True)
            wall=perf_counter()-start
            assert value.strip()==expected
            out.append(dict(arm=name,trial=t,wall=wall,bytes=pk.stat().st_size,sha=sha256(pk.read_bytes()).hexdigest()))
    (area/'independent.json').write_text(json.dumps(dict(core=core,repetitions=out),indent=2)+'\n')
    print(len(out),'correct current-source cold reads at six genuine native dates')


if __name__=='__main__':main()
