"""Check fixed-width merge, both cursor advances and every stable child rank."""

import argparse
from collections import Counter
from itertools import combinations_with_replacement
import json
from pathlib import Path
from random import Random

from packed_digit_runs import Layout, Packed, merge


def exercise(p, a, b, counts):
    out, bits = merge(Packed.from_values(p,a), Packed.from_values(p,b))
    expected = sorted([(v,0) for v in a]+[(v,1) for v in b])
    assert out.size == bits.size == len(expected)
    assert len(out.words) == (len(expected)+p.lanes-1)//p.lanes
    r = 0
    for i,(v,side) in enumerate(expected):
        assert out.at(i) == v and bits.at(i) == side and bits.rank1(i) == r
        assert v == (b[r] if side else a[i-r])
        r += side
    assert bits.rank1(out.size) == len(b)
    assert all(w.bit_length() <= p.lanes*p.width for w in out.words)
    assert all(w.bit_length() <= p.word_bits for w in bits.words)
    counts['compared_lanes'] += out.size
    counts['packed_output_windows'] += len(out.words)
    counts['merges'] += 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--json', type=Path)
    args = parser.parse_args()
    counts, rng = Counter(), Random(6701)
    for u in (1,2,4,8):
        layout = Layout(2,u)
        small = [a for n in range(5) for a in combinations_with_replacement(range(4),n)]
        for a in small:
            for b in small:
                exercise(layout,a,b,counts)
    for width,u in ((3,4),(5,8),(9,16),(16,32)):
        layout = Layout(width,u)
        for _ in range(40):
            a,b = [sorted(rng.randrange(1<<width) for _ in range(rng.randrange(5*u+1))) for _ in range(2)]
            exercise(layout,a,b,counts)
    result = dict(passed=True, counts=dict(counts), oracle='scalar stable (digit,side) order',
                  timing_run=False, complete_sota_confirmed=False)
    output = json.dumps(result,sort_keys=True,indent=2)
    if args.json:
        args.json.write_text(output+'\n')
    print(output)


if __name__ == '__main__':
    main()
