"""Check the structural invariants used by THEORY.md at very large endpoints.

These implicit trees have no source records or cryptographic security level.
Finite diagnostics complement, and do not substitute for, the argument.
"""
import json
from pathlib import Path
import random
import unittest
import model

HERE = Path(__file__).resolve().parent


def ilog(n, b):
    assert n >= 1
    out = 0
    while n >= b:
        n //= b
        out += 1
    return out


def common_prefix(a, b):
    i = 0
    while i < min(len(a),len(b)) and a[i] == b[i]:
        i += 1
    return i


def decomposition(m, n, b):
    old = model.partition(model.peaks(m,b),b)
    new = model.partition(model.peaks(n,b),b)
    k = 2+ilog(n-m,b)
    prefix = common_prefix(old,new)
    new_peaks = {node for group in new for node in group}
    unmatched = {group[0]:group for group in new[prefix:]}
    remnants = []
    long_prefixes = 0
    for group in old[prefix:]:
        other = unmatched.pop(group[0], [])
        keep = common_prefix(group,other)
        # No surviving old mountain moves to a different range or survives
        # after the first changed input in its original range.
        assert all(node not in new_peaks for node in group[keep:])
        if any(node.height >= k for node in group[:keep]):
            long_prefixes += 1
        remnants.extend(group[keep:])
        remnants.extend(other[keep:])
    for group in unmatched.values():
        remnants.extend(group)
    high = sum(node.height >= k for node in remnants)
    assert long_prefixes <= 2, (m,n,b,long_prefixes)
    assert high <= b+1, (m,n,b,high)
    assert len(remnants) <= 2*b*k+b+1
    return {'long_inner_prefixes':long_prefixes,'remaining_high_mountains':high,
            'remaining_mountains':len(remnants),'height_threshold':k}


def check_cut(m, n, b):
    result = decomposition(m,n,b)
    old, new = model.root(m,b), model.root(n,b)
    cut, count, _ = model.common_cut(old,new)
    at = 0
    for node in cut:
        assert node.start == at
        at += node.size
    assert at == n and sum(x.size for x in cut[:count]) == m
    result['cut_summaries'] = len(cut)
    for r in sorted({1,2,3,16,256,n//2,n}):
        if r > n:
            continue
        h = 1+ilog((b-1)*(r-1)+1,b)
        overhead = 4*ilog(b*(h+1),2)+6+16  # threshold eight in both layers
        siblings, hashes = model.profile_path(new,n-r)
        assert siblings <= (b-1)*h+overhead
        assert hashes <= h+overhead
    return result


def fixtures():
    for b in (2,3,4,5):
        for h in (4,8,16,32,64,128,256,512,1024):
            birth = b**h+model.delay(h,b)
            for delta in (1,2,16,256):
                if delta < birth:
                    yield b,birth-delta,birth,'first_high_birth'
            for multiple in (2,7):
                end = multiple*b**h+model.delay(h,b)
                yield b,end-1,end,'later_high_birth'
    rng = random.Random(19092026)
    for b in (2,3,4,5):
        for bits in (32,64,128,256,512,1024):
            for _ in range(16):
                n = (1 << (bits-1)) | rng.getrandbits(bits-1)
                d = min(n-1,1+ rng.getrandbits(rng.randrange(0,bits)))
                yield b,n-d,n,'random_interval'


class Tests(unittest.TestCase):
    def test_large_endpoint_decomposition_and_cuts(self):
        rows = []
        for b,m,n,kind in fixtures():
            result = check_cut(m,n,b)
            rows.append({'radix':b,'old':str(m),'new':str(n),'kind':kind,**result})
        (HERE/'coherence-results.json').write_text(json.dumps(rows,indent=2)+'\n')

    def test_constant_range_suffix_at_high_events(self):
        for b in (2,3,4,5):
            for h in (4,8,16,32,64,128,256,512,1024):
                for multiple in (1,2,7):
                    n = multiple*b**h+model.delay(h,b)
                    for end in (n-1,n,n+1):
                        a = model.partition(model.peaks(end-1,b),b)
                        c = model.partition(model.peaks(end,b),b)
                        p = common_prefix(a,c)
                        self.assertLessEqual(len(a)-p,3)
                        self.assertLessEqual(len(c)-p,3)


if __name__ == '__main__':
    unittest.main()
