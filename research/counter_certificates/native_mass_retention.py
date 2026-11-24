"""A conventional equal-budget native literal cache keyed by immutable subtree leaf count."""

from collections import Counter
from hashlib import sha256
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from external_prefix_caps import encode
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import _rank, _write


def make(loc, dest, budget):
    plan = NativePlan(loc)
    j = plan.branch_rows
    mass = [1]*len(plan.hashes)
    for i in reversed(range(j)):
        a, b = plan.pairs[i]
        require(min(a, b) > i, 'non-topological native site order')
        mass[i] = mass[a]+mass[b]
    counts = Counter(mass[:j])
    empty_rank, desc = _rank(bytearray(j))
    mask_bytes = len(empty_rank)

    def price(lower, count):
        sections = {'mask': [8, mask_bytes, *desc], 'hashes': [8+mask_bytes, 32*count]}
        return 8+mask_bytes+32*count+len(encode([[lower, plan.identity], sections]))+4

    cutoff = max(counts, default=0)+1
    kept = count = 0
    require(price(cutoff, 0) <= budget, 'native budget smaller than its mask and header')
    for size in sorted(counts, reverse=True):
        count += counts[size]
        if price(size, count) <= budget:
            cutoff, kept = size, count
    mask = bytearray(x >= cutoff for x in mass[:j])
    digests = b''.join(plan.hashes[i] for i, set_bit in enumerate(mask) if set_bit)
    with NamedTemporaryFile(dir=dest.parent, prefix='.'+dest.name+'.', delete=False) as tmp:
        temporary = Path(tmp.name)
    try:
        _write(temporary, b'VIsmall1', [cutoff, plan.identity], {'mask': _rank(mask), 'hashes': (digests, [])})
        physical = temporary.stat().st_size
        require(physical == price(cutoff, kept) <= budget and len(digests) == 32*kept, 'native tariff mismatch')
        fingerprint = sha256(temporary.read_bytes()).hexdigest()
        os.replace(temporary, dest)
    finally:
        temporary.unlink(missing_ok=True)
    return dict(threshold=cutoff, retained_words=kept, bytes=physical, budget=budget,
                sha256=fingerprint, mass_additions=j,
                primitive_leaves=len(plan.hashes)-j)
