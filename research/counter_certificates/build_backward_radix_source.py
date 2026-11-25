"""Build the original-CARRY backward directory in a committed isolated checkout."""

from argparse import ArgumentParser
from pathlib import Path

from build_frequency_bank_source import build


GUEST='backward_radix_source'
AREA=Path('tmp/backward-radix-source-2026-11-25').resolve()
SCRATCH=Path('/dev/shm/ats-backward-radix-source')
FILES=[f'step/src/bin/{GUEST}/{n}.rs' for n in ('main','origin','radix')]


if __name__=='__main__':
    args=ArgumentParser(description=__doc__)
    args.add_argument('--revision',default='HEAD')
    args.add_argument('--scratch',type=Path,default=SCRATCH)
    args.add_argument('--out',type=Path,default=AREA/'approved')
    o=args.parse_args()
    build(o.revision,o.scratch.resolve(),o.out.resolve(),binary=GUEST,target_files=FILES)
