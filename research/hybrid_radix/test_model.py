"""Calendar, root and historical-coherence checks for mixed arities."""
import heapq
import json
from pathlib import Path
import random
import sys
import unittest
import model

HERE = Path(__file__).resolve().parent
TOPOLOGIES = (('flat', 8), ('nested', 0), ('nested', 8))
sys.setrecursionlimit(20000)


def earlier_shape(node, profile):
    if node.height is not None:
        return model.perfect(node.start, node.height, profile)
    return model.join(tuple(earlier_shape(x, profile) for x in node.children()))


def check_heap_calendar(profile, limit):
    queue, height = [], 1
    while profile.width(height)+profile.delay(height) <= limit:
        heapq.heappush(queue, (profile.width(height)+profile.delay(height), height, 0))
        height += 1
    forest, old_groups, merges = [], [], 0
    max_changed_old = max_changed_new = 0
    for n in range(1, limit+1):
        forest.append(model.perfect(n-1, 0, profile))
        due = None
        if queue and queue[0][0] == n:
            when, due, start = heapq.heappop(queue)
            assert not queue or queue[0][0] > n, ('two events', n, profile)
            position = next(i for i, x in enumerate(forest) if x.start == start)
            arity = profile.arity(due)
            children = forest[position:position+arity]
            assert len(children) == arity and all(x.height == due-1 for x in children)
            forest[position:position+arity] = [model.join(children)]
            merges += 1
            width = profile.width(due)
            if when+width <= limit:
                heapq.heappush(queue, (when+width, due, start+width))
        assert profile.event(n) == due, (n, profile, due, profile.event(n))
        assert forest == model.peaks(n, profile), (n, profile)
        assert n+merges == profile.retained_hashes(n)
        groups = model.partition(forest)
        prefix = model.common_prefix(old_groups, groups)
        max_changed_old = max(max_changed_old, len(old_groups)-prefix)
        max_changed_new = max(max_changed_new, len(groups)-prefix)
        assert len(old_groups)-prefix <= 3 and len(groups)-prefix <= 3
        if n > 1:
            model.decomposition(n-1, n, profile)
        old_groups = groups
    return {'ternary_levels': profile.ternary_levels, 'appends': limit,
            'bottom_merges': merges, 'retained_hashes': limit+merges,
            'max_changed_old_ranges': max_changed_old, 'max_changed_new_ranges': max_changed_new}


def close_cut(root, cut):
    stack, at = [(root, False)], 0
    closed = []
    while stack:
        node, finish = stack.pop()
        if finish:
            arity = len(node.children())
            children = closed[-arity:]
            del closed[-arity:]
            closed.append(model.join(children))
        elif at < len(cut) and node == cut[at]:
            closed.append(cut[at])
            at += 1
        else:
            stack.append((node, True))
            stack.extend((x, False) for x in reversed(node.children()))
    assert at == len(cut) and closed == [root]


def check_history(m, n, profile, mode, flat_limit):
    old = model.root(m, profile, mode, flat_limit)
    new = model.root(n, profile, mode, flat_limit)
    cut, prefix, splits = model.common_cut(old, new)
    close_cut(old, cut[:prefix])
    close_cut(new, cut)
    counters = model.decomposition(m, n, profile)
    for recency in sorted({1, 2, 3, 16, 256, n//2, n}):
        if recency > n:
            continue
        height = profile.recency_height(recency)
        overhead = 4*((3*(height+1)).bit_length()-1)+6+2*flat_limit
        siblings, branches = model.profile_path(new, n-recency)
        if mode == 'nested':
            assert siblings <= profile.bottom_siblings(height)+overhead
            assert branches <= height+overhead
    return {'ternary_levels': profile.ternary_levels, 'mode': mode, 'flat_limit': flat_limit,
            'old': str(m), 'new': str(n), 'increment': str(n-m), 'bits': n.bit_length(),
            'cut_nodes': len(cut), 'old_cut_nodes': prefix, 'splits': splits, **counters}


def large_cases(profile):
    for height in sorted({2, 3, 4, 8, 16, 32, 64, 128, 256, 512, 1024,
                          profile.ternary_levels, profile.ternary_levels+1, profile.ternary_levels+2}):
        if height < 1:
            continue
        for multiple in (1, 2, 7):
            birth = multiple*profile.width(height)+profile.delay(height)
            for increment in (1, 2, 16, 256):
                if increment < birth:
                    yield birth-increment, birth, 'high_birth'
    rng = random.Random(23092026)
    for bits in (32, 64, 128, 256, 512, 1024):
        for _ in range(12):
            n = (1 << bits) | rng.getrandbits(bits)
            increment = min(n-1, 1+rng.getrandbits(rng.randrange(bits)))
            yield n-increment, n, 'random_interval'


class Tests(unittest.TestCase):
    def test_heap_events_forest_counts_and_range_updates(self):
        results = [check_heap_calendar(model.Profile(levels), 32768) for levels in (0, 1, 2, 3, 4, 6)]
        (HERE/'calendar-results.json').write_text(json.dumps(results, indent=2)+'\n')

    def test_uniform_radix_endpoints_match_prior_trees(self):
        for levels, radix in ((0, 2), (20, 3)):
            profile = model.Profile(levels)
            for n in list(range(1, 258))+[4096, 6561, 65536, 1000003]:
                for mode, limit in TOPOLOGIES:
                    self.assertEqual(model.root(n, profile, mode, limit),
                                     earlier_shape(model.prior.root(n, radix, mode, limit), profile))

    def test_all_small_historical_pairs(self):
        for levels in (0, 1, 2, 3, 4):
            profile = model.Profile(levels)
            for mode, limit in TOPOLOGIES:
                roots = [None]+[model.root(n, profile, mode, limit) for n in range(1, 97)]
                for n in range(2, 97):
                    for m in range(1, n):
                        cut, prefix, _ = model.common_cut(roots[m], roots[n])
                        close_cut(roots[m], cut[:prefix])
                        close_cut(roots[n], cut)

    def test_large_endpoint_coherence(self):
        rows = []
        for levels in (0, 1, 2, 3, 4):
            profile = model.Profile(levels)
            for m, n, kind in large_cases(profile):
                for mode, limit in TOPOLOGIES:
                    row = check_history(m, n, profile, mode, limit)
                    row['kind'] = kind
                    rows.append(row)
        (HERE/'history-results.json').write_text(json.dumps(rows, indent=2)+'\n')


if __name__ == '__main__':
    unittest.main()
