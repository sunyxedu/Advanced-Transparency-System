"""Build the independently enrolled old-head continuation from its pinned repository revision."""

from argparse import ArgumentParser
from pathlib import Path
from build_frequency_bank_source import build


GUEST='batch_spine_step'
AREA=Path('tmp/batch-spine-step-2026-11-25').resolve()
ID=AREA/'approved'/(GUEST+'.id')
PROGRAM=AREA/'approved'/(GUEST+'.bin')
FILES=['step/src/bin/backward_radix_source/origin.rs',*[f'step/src/bin/{GUEST}/{x}.rs' for x in ('main','numeric','semantic')]]


if __name__=='__main__':
    c=ArgumentParser();c.add_argument('--revision',default='HEAD');c.add_argument('--out',type=Path,default=AREA/'approved')
    c.add_argument('--scratch',type=Path,default=Path('/dev/shm/ats-spine-incremental'))
    a=c.parse_args();build(a.revision,a.scratch.resolve(),a.out.resolve(),binary=GUEST,target_files=FILES)
