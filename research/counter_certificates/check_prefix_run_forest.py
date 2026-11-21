"""Verify arbitrary published prefixes, transport point witnesses, and compare independently built histories."""

import argparse
from hashlib import sha256
import json
from math import prod
from pathlib import Path

from check_static_rsa_vector import read
import external_prefix_caps as caps
import delayed_run_schedule as geometry
import paced_row_forest as paced
import prefix_run_forest as forest
import signed_run_support as support


def rejected(operation):
    try:
        operation()
    except ValueError:
        return
    raise AssertionError("accepted inconsistent historical roots")


def geometry_check(p, n):
    touched = 0
    for hi in range(1, n+1):
        for lo in range(1, hi):
            levels = paced.path(p, hi, lo-1)
            digits = p.digits(lo)
            first = levels[0][0]
            assert digits[first:] == p.digits(hi)[first:]
            for r, base, later, _, _ in levels:
                prior = digits[r-1] if r <= len(digits) else 0
                if prior:
                    assert base == lo//p.clocks[r-1].m-prior and prior <= later
                    after = list(forest.cover(later, p.degree(r)))
                    for left in forest.cover(prior, p.degree(r)):
                        assert any(x.start <= left.start and left.start+left.width <= x.start+x.width for x in after)
                    touched += 1
    return touched


def transport(a, rank, base, old, later, index):
    """Use only the public group, certified Zs, old point proof and primes in the reduction."""
    p, be = a.p, a.p.backend
    b = p.degree(rank)
    left, right = geometry.locate(old,b,index), geometry.locate(later,b,index)
    if left == right:
        return False
    old_header = a.history[rank-1][base+old]
    new_header = a.history[rank-1][base+later]
    old_run = old_header.cell(left.slot)[0]
    new_run = new_header.cell(right.slot)[0]
    w = be.unit(old_run.job.opening(index)) if old_run.job else 1
    tail = right.start+right.width
    other = [s for s in forest.cover(old,b) if s != left and right.start <= s.start < tail]
    other.extend(forest.suffix(max(old,right.start),tail))
    for span in other:
        c, cert = a.supported(rank,base,span)
        z = support.check(p,rank,base,span,c,cert)
        exponent = prod(be.primes[j] for j in range(b) if j != index and not span.start <= j < span.start+span.width)
        w = w*pow(z,exponent,be.modulus) % be.modulus
    value = a.children[rank-1][base+index]
    be.check(b,index,value,be.wire(new_run.c),be.wire(w))
    assert be.wire(w) == new_run.job.opening(index)
    return True


def build(p, rows):
    a = forest.Archive(p)
    previous = a.cuts[0]
    for row in rows:
        cp, packet = a.append(row)
        assert forest.advance(p, previous, row, packet) == cp
        previous = cp
    return a


def exercise(be, arities, n):
    p = forest.Profile(be,sha256(b"native prefix and original position").digest(),n,arities=arities)
    rows = [sha256(b"row"+i.to_bytes(4,"big")).digest() for i in range(n)]
    a = build(p, rows)
    pairs = longest = transported = mature = 0
    for hi in range(n+1):
        old = range(hi+1) if n <= 17 else sorted({0, hi, max(0,hi-1), hi//3, hi//2, 2*hi//3})
        for lo in old:
            packet = a.consistency(lo,hi)
            forest.check_consistency(p,a.cuts[lo],a.cuts[hi],packet)
            pairs += 1
            longest = max(longest,len(packet))
            if 0 < lo < hi:
                for group in caps.decode(packet)[3]:
                    mature += sum(len(r) == 4 for r in group[2]) + sum(len(x[1]) == 4 for x in group[3])
                for r,base,later,_,_ in paced.path(p,hi,lo-1):
                    prior = (lo//p.clocks[r-1].m) % p.degree(r)
                    if prior and prior < later and transported < 24:
                        for index in sorted({0,prior-1,prior//2}):
                            transported += transport(a,r,base,prior,later,index)
    # Independent archives are allowed to agree through m and diverge immediately after m.
    split = n//3
    changed = list(rows)
    changed[split] = sha256(b"other payload").digest()
    other = build(p, changed)
    assert a.cuts[split] == other.cuts[split] and a.cuts[-1] != other.cuts[-1]
    valid = a.consistency(split,n,later_archive=other)
    forest.check_consistency(p,a.cuts[split],other.cuts[n],valid)
    for m in (split+1, n-1):
        wire = a.consistency(m,n,later_archive=other)
        rejected(lambda: forest.check_consistency(p,a.cuts[m],other.cuts[n],wire))
    rejected(lambda: forest.check_consistency(p,a.cuts[n],other.cuts[n],caps.encode([])))
    assert transported > 0
    return dict(records=n, arities=p.arities, verified_pairs=pairs, longest_explicit_bytes=longest,
                longer_run_supports_checked=mature, transported_native_points=transported,
                geometry_subgroups=geometry_check(p,n), mixed_history_controls=4)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("parameters",type=Path)
    opts=parser.parse_args()
    backend=read(opts.parameters)
    print(json.dumps(dict(setup=backend.identity.hex(),dense=exercise(backend,(8,4),17),
                          mixed=exercise(backend,(16,4,4),69)),indent=2))
