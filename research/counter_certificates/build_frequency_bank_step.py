"""Build the recursive sparse frequency-bank update program independently of its old seed."""

import argparse
from pathlib import Path
from build_frequency_bank_source import build,SCRATCH

GUEST='frequency_bank_step'
AREA=Path('tmp/frequency-bank-step-2026-11-25').resolve()
ID=AREA/'approved'/(GUEST+'.id')
PROGRAM=AREA/'approved'/(GUEST+'.bin')
FILES=['step/src/bin/ordered_catalog_cut_source/catalog.rs','step/src/bin/frequency_bank_source/births.rs',
       *[f'step/src/bin/{GUEST}/{n}.rs' for n in ('main','patch','birth_cut')]]

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--revision',default='HEAD')
    p.add_argument('--scratch',type=Path,default=SCRATCH)
    q=p.parse_args()
    build(q.revision,q.scratch.resolve(),AREA/'approved',binary=GUEST,target_files=FILES)
