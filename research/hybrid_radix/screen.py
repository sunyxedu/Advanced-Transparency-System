"""Matched logical proof costs and an exact, ideal all-history inventory.

This script counts symbolic trees. Global interning is not an achieved
online archive, and none of these counts are native timings.
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import random
import subprocess
import time
import model

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
TOPOLOGIES = (('flat', 8), ('nested', 0), ('nested', 8))


class Inventory:
    def __init__(self):
        self.physical = {}
        self.identities = {}
        self.max_new_trees = 0

    def intern(self, node):
        physical = (node.start, node.height) if node.height is not None else None
        if physical is not None and physical in self.physical:
            return self.physical[physical]
        key = ('leaf', node.start) if node.size == 1 else tuple(self.intern(x) for x in node.children())
        if key not in self.identities:
            self.identities[key] = len(self.identities)
        identity = self.identities[key]
        if physical is not None:
            self.physical[physical] = identity
        return identity

    def include(self, root):
        before = len(self.identities)
        self.intern(root)
        self.max_new_trees = max(self.max_new_trees, len(self.identities)-before)


def inventory(profile, mode, flat_limit, capacity):
    pool = Inventory()
    for n in range(1, capacity+1):
        pool.include(model.root(n, profile, mode, flat_limit))
    total = len(pool.identities)
    mountains = profile.retained_hashes(capacity)
    assert total >= mountains
    return {'ternary_levels': profile.ternary_levels, 'mode': mode, 'flat_limit': flat_limit,
            'capacity': capacity, 'distinct_trees_in_all_history': total,
            'completed_mountain_hashes': mountains, 'other_history_trees': total-mountains,
            'maximum_new_distinct_trees_per_checkpoint': pool.max_new_trees}


def historical_queries(n):
    queries = []
    for repetition in range(3):
        rng = random.Random(24092026+repetition)
        for _ in range(256):
            end = rng.randrange(1, n+1)
            queries.append((end, rng.randrange(end)))
    return queries


def query_profile(n, profile, mode, flat_limit, historical):
    current = model.root(n, profile, mode, flat_limit)
    sibling_sum, branch_sum = model.path_totals(current)
    old_siblings = old_branches = 0
    for end, index in historical:
        siblings, branches = model.profile_path(model.root(end, profile, mode, flat_limit), index)
        old_siblings += siblings
        old_branches += branches
    points = []
    for recency in sorted({1, 2, 16, 256, n}):
        if recency <= n:
            siblings, branches = model.profile_path(current, n-recency)
            points.append({'recency': recency, 'siblings': siblings, 'branch_hashes': branches})
    histories = []
    for increment in (1, 2, 16, 256, 65536):
        if increment >= n:
            continue
        old = model.root(n-increment, profile, mode, flat_limit)
        cut, prefix, splits = model.common_cut(old, current)
        histories.append({'increment': increment, 'cut_nodes': len(cut),
                          'old_prefix_nodes': prefix, 'splits': splits})
    return {'ternary_levels': profile.ternary_levels, 'mode': mode, 'flat_limit': flat_limit,
            'n': n, 'retained_mountain_hashes': profile.retained_hashes(n),
            'leading_mountain_hashes_per_record': str(profile.leading_hashes()),
            'current_all_positions_mean_siblings': sibling_sum/n,
            'current_all_positions_mean_branch_hashes': branch_sum/n,
            'historical_sample_size': len(historical),
            'historical_mean_siblings': old_siblings/len(historical),
            'historical_mean_branch_hashes': old_branches/len(historical),
            'fixed_recencies': points, 'historical_consistency': histories}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--history-capacity', type=int, default=8192)
    parser.add_argument('--lengths', type=int, nargs='+',
                        default=[65536, 531441, 1000003, 1048576, 1594323, 1000000007, 2**40])
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit('Refusing to overwrite existing results')
    assert args.history_capacity >= 1 and all(n > 1 for n in args.lengths)
    sources = [HERE/'model.py', HERE/'screen.py', HERE/'test_screen.py',
               HERE.parent/'radix_delayed/model.py', HERE.parent/'radix_delayed/mmb_reference.py']
    out = {'metadata': {
        'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'python': platform.python_version(),
        'git_head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=REPO, text=True).strip(),
        'git_status': subprocess.check_output(['git', 'status', '--short'], cwd=REPO, text=True),
        'scope': 'symbolic all-history inventory and logical proof costs; no runtime benchmark',
        'historical_sampling': 'three fixed seeds, 256 uniform endpoints and uniform positions each; identical queries for all profiles',
        'history_inventory': 'all checkpoints, distinct indexed leaves, exact child-identity interning',
        'source_sha256': {str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
    }, 'inventories': [], 'queries': []}
    for levels in range(5):
        profile = model.Profile(levels)
        for mode, limit in TOPOLOGIES:
            row = inventory(profile, mode, limit, args.history_capacity)
            out['inventories'].append(row)
            print('history', levels, mode, limit, row['distinct_trees_in_all_history'], flush=True)
    for n in args.lengths:
        historical = historical_queries(n)
        for levels in range(5):
            profile = model.Profile(levels)
            for mode, limit in TOPOLOGIES:
                row = query_profile(n, profile, mode, limit, historical)
                out['queries'].append(row)
        print('queries', n, flush=True)
    out['metadata']['finished_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(out, indent=2)+'\n')


if __name__ == '__main__':
    main()
