"""Build the registered causal batch spine source from an isolated Git tree."""

from argparse import ArgumentParser
from pathlib import Path

from build_frequency_bank_source import build


GUEST='batch_spine_source'
AREA=Path('tmp/batch-spine-source-2026-11-25').resolve()
SCRATCH=Path('/dev/shm/ats-batch-spine-source')
FILES=['step/src/bin/backward_radix_source/origin.rs',
       *[f'step/src/bin/{GUEST}/{name}.rs' for name in ('main','slots','spine')]]


if __name__=='__main__':
    p=ArgumentParser(description=__doc__);p.add_argument('--revision',default='HEAD')
    p.add_argument('--scratch',type=Path,default=SCRATCH);p.add_argument('--out',type=Path,default=AREA/'approved')
    o=p.parse_args();build(o.revision,o.scratch.resolve(),o.out.resolve(),binary=GUEST,target_files=FILES)
