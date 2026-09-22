"""Exact historical closing and recency checks for the changed outer root."""
import json
from pathlib import Path
import random
import sys
import unittest
import model

HERE = Path(__file__).resolve().parent
sys.setrecursionlimit(20000)


def close(root, cut):
    stack, values, at = [(root, False)], [], 0
    while stack:
        node, finish = stack.pop()
        if finish:
            count = len(node.children())
            children = values[-count:]
            del values[-count:]
            values.append(model.base.join(children))
        elif at < len(cut) and node == cut[at]:
            values.append(cut[at])
            at += 1
        else:
            stack.append((node, True))
            stack.extend((x, False) for x in reversed(node.children()))
    assert values == [root] and at == len(cut)


def check(m, n, profile, limit):
    old, new, (cut, prefix, splits) = model.common_cut(m, n, profile, limit)
    close(old, cut[:prefix])
    close(new, cut)
    for recency in sorted({1, 2, 3, 16, 256, n//2, n}):
        if recency > n:
            continue
        height = profile.recency_height(recency)
        overhead = 4*((3*(height+1)).bit_length()-1)+7+2*limit
        siblings, branches = model.base.profile_path(new, n-recency)
        assert siblings <= profile.bottom_siblings(height)+overhead
        assert branches <= height+overhead
    return {'ternary_levels': profile.ternary_levels, 'flat_limit': limit,
            'old': str(m), 'new': str(n), 'increment': str(n-m), 'bits': n.bit_length(),
            'cut_nodes': len(cut), 'old_prefix_nodes': prefix, 'splits': splits}


class Tests(unittest.TestCase):
    def test_all_small_history_pairs(self):
        for levels in range(5):
            profile = model.Profile(levels)
            for limit in (0, 8):
                roots = [None]+[model.root(n, profile, flat_limit=limit) for n in range(1, 130)]
                for n in range(2, 130):
                    for m in range(1, n):
                        cut, prefix, _ = model.base.common_cut(roots[m], roots[n])
                        close(roots[m], cut[:prefix])
                        close(roots[n], cut)

    def test_unbuffered_wrapper_matches_frozen_roots(self):
        for levels in range(5):
            profile = model.Profile(levels)
            for n in range(1, 513):
                for mode, limit in (('flat', 8), ('nested', 0), ('nested', 8)):
                    self.assertEqual(model.root(n, profile, mode, limit, False),
                                     model.base.root(n, profile, mode, limit))

    def test_large_endpoints_and_high_merges(self):
        rows = []
        for levels in range(5):
            profile = model.Profile(levels)
            for height in (4, 8, 16, 32, 64, 128, 256, 512, 1024):
                for multiplier in (1, 2, 7):
                    n = multiplier*profile.width(height)+profile.delay(height)
                    for increment in (1, 2, 16, 256):
                        if increment >= n:
                            continue
                        for limit in (0, 8):
                            row = check(n-increment, n, profile, limit)
                            row['kind'] = 'high_merge'
                            rows.append(row)
            rng = random.Random(25092026)
            for bits in (32, 64, 128, 256, 512, 1024):
                for _ in range(12):
                    n = (1 << bits) | rng.getrandbits(bits)
                    increment = 1+rng.getrandbits(rng.randrange(bits))
                    for limit in (0, 8):
                        row = check(n-increment, n, profile, limit)
                        row['kind'] = 'random_interval'
                        rows.append(row)
        (HERE/'history-results.json').write_text(json.dumps(rows, indent=2)+'\n')


if __name__ == '__main__':
    unittest.main()
