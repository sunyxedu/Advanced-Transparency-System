"""Check each literal admission bit and stored hash using the chronological stock node file."""

import argparse
from pathlib import Path

from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import _Sections
from vindex_external_audit import NODE


def check(loc, file):
    plan = NativePlan(loc)
    table = _Sections(file, (b'VIsmall1',), mapped=True, meter=False)
    try:
        cutoff, identity = table.config
        require(identity == plan.identity, 'wrong native historical corpus')
        masses = [0]
        retained = 0
        for old, (_, _, code, a, b, digest) in enumerate(NODE.iter_unpack((loc/'nodes').read_bytes()), 1):
            require(not code or min(a, b) > 0 and max(a, b) < old, 'native child was unavailable at publication')
            size = masses[a]+masses[b] if code else 1
            masses.append(size)
            if not code:
                continue
            i = plan.id_by_old[old]
            pos = table.rank('mask', i)
            present = pos != (table.rank('mask', i-1) if i else 0)
            require(present == (size >= cutoff), 'wrong mass threshold for original fork')
            if present:
                require(table.digest('hashes', pos-1) == digest, 'retained word differs from original store')
                retained += 1
        require(retained*32 == table.tables['hashes'][1], 'extra original labels in literal bank')
        return dict(forks=plan.branch_rows, retained=retained, threshold=cutoff)
    finally:
        table.close()


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('source', type=Path)
    cli.add_argument('table', type=Path)
    args = cli.parse_args()
    print(check(args.source, args.table))
