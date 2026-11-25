"""Reproduce the raw-signature/WASM origin and fresh complete-role controls for the four corpora."""

from argparse import ArgumentParser
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from compare_backward_full import make
from compare_backward_workload import AREA,prepare


def run(action,case):
    d=AREA/case
    if action=='prepare':
        _,_,facts=prepare(case)
        (d/'source.json').write_text(json.dumps(facts,indent=2)+'\n')
        return
    facts=json.loads((d/'source.json').read_bytes())
    if action=='first':
        costs=make(case)
        program=Path(__file__).with_name('compare_backward_full.py').resolve()
        with TemporaryDirectory() as tmp:
            p=subprocess.run([sys.executable,program,d/'public.cfg',d/'full.bundle'],cwd=tmp,capture_output=True,check=True)
        report=json.loads(p.stdout);report['complete_individual_bytes']=costs
        (d/'first-reader.json').write_text(json.dumps(report,indent=2)+'\n')
    else:
        program=Path(__file__).with_name('compare_backward_origin.py').resolve()
        for fact in reversed(facts):
            e=fact['epoch'];latest=e==facts[-1]['epoch']
            mode='compile' if latest else 'direct'
            if action=='prefix' and latest:continue
            with TemporaryDirectory() as tmp:
                subprocess.run([sys.executable,program,mode,d/f'public-{e}.cfg',d/f'source-{e}',d/'schedule',d/f'{mode}-{e}.json'],
                               cwd=tmp,check=True)
    print(case,action,flush=True)


if __name__=='__main__':
    p=ArgumentParser(description=__doc__);p.add_argument('action',choices=['prepare','enroll','prefix','first'])
    p.add_argument('case',choices=['sabre','argon','go49152','go']);q=p.parse_args();run(q.action,q.case)
