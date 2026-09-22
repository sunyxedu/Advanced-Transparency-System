"""Exact layer inventories and matched logical proof costs, without timings."""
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
KINDS = ('flat', 'nested', 'nested8', 'buffered')


def settings(kind):
    assert kind in KINDS
    return ('flat' if kind == 'flat' else 'nested', 8 if kind == 'nested8' else 0, kind == 'buffered')


def root(n, profile, kind):
    mode, limit, buffered = settings(kind)
    return model.root(n, profile, mode, limit, buffered)


class Inventory:
    def __init__(self, profile):
        self.profile = profile
        self.identities = {}
        self.physical = {}
        self.mountains = set()
        self.layers = {'inner': set(), 'outer': set()}
        self.maximum_new = 0

    def identity(self, key):
        if key not in self.identities:
            self.identities[key] = len(self.identities)
        return self.identities[key]

    def intern(self, node):
        assert node.profile == self.profile
        physical = (node.start, node.height) if node.height is not None else None
        if physical is not None and physical in self.physical:
            return self.physical[physical]
        key = ('leaf', node.start) if node.size == 1 else tuple(self.intern(x) for x in node.children())
        identity = self.identity(key)
        if physical is not None:
            self.physical[physical] = identity
        return identity

    def completed(self, node):
        assert node.height is not None
        identity = self.intern(node)
        if identity in self.mountains:
            return
        self.mountains.add(identity)
        if node.size > 1:
            for child in node.children():
                self.completed(child)

    def join(self, children, layer):
        identity = self.identity(tuple(self.intern(x) for x in children))
        node = model.base.join(children)
        if node.height is not None:
            key = node.start, node.height
            assert key not in self.physical or self.physical[key] == identity
            self.physical[key] = identity
        self.layers[layer].add(identity)
        return node

    def bag(self, nodes, mode, limit, layer):
        if mode == 'flat' or len(nodes) <= limit:
            value = nodes[0]
            for node in nodes[1:]:
                value = self.join((value, node), layer)
            return value
        def substitute(node):
            if node.size == 1:
                return nodes[node.start]
            return self.join(tuple(substitute(x) for x in node.children()), layer)
        return substitute(model.base.prior.meta_shape(len(nodes)))

    def include(self, n, kind):
        before = len(self.identities)
        mode, limit, buffered = settings(kind)
        peaks = model.base.peaks(n, self.profile)
        for peak in peaks:
            self.completed(peak)
        ranges = [self.bag(group, mode, limit, 'inner') for group in model.base.partition(peaks)]
        if buffered and len(ranges) > 1:
            value = self.join((self.bag(ranges[:-1], mode, limit, 'outer'), ranges[-1]), 'outer')
        else:
            value = self.bag(ranges, mode, limit, 'outer')
        assert value == root(n, self.profile, kind)
        self.maximum_new = max(self.maximum_new, len(self.identities)-before)

    def result(self, n, kind):
        inner = self.layers['inner']-self.mountains
        outer = self.layers['outer']-self.mountains
        assert len(self.mountains) == self.profile.retained_hashes(n)
        assert len(self.mountains)+len(inner | outer) == len(self.identities)
        return {'ternary_levels': self.profile.ternary_levels, 'kind': kind, 'capacity': n,
                'distinct_trees_in_all_history': len(self.identities),
                'completed_mountain_hashes': len(self.mountains),
                'nonmountain_inner_only': len(inner-outer),
                'nonmountain_outer_only': len(outer-inner),
                'nonmountain_both_layers': len(inner & outer),
                'maximum_new_distinct_trees_per_checkpoint': self.maximum_new}


def historical_queries(n):
    queries = []
    for repetition in range(3):
        rng = random.Random(24092026+repetition)
        for _ in range(256):
            end = rng.randrange(1, n+1)
            queries.append((end, rng.randrange(end)))
    return queries


def query_profile(n, profile, kind, historical):
    current = root(n, profile, kind)
    sibling_sum, branch_sum = model.base.path_totals(current)
    old_siblings = old_branches = 0
    for end, index in historical:
        siblings, branches = model.base.profile_path(root(end, profile, kind), index)
        old_siblings += siblings
        old_branches += branches
    points = []
    for recency in sorted({1, 2, 16, 256, n}):
        if recency <= n:
            siblings, branches = model.base.profile_path(current, n-recency)
            points.append({'recency': recency, 'siblings': siblings, 'branch_hashes': branches})
    histories = []
    for increment in (1, 2, 16, 256, 65536):
        if increment < n:
            cut, prefix, splits = model.base.common_cut(root(n-increment, profile, kind), current)
            histories.append({'increment': increment, 'cut_nodes': len(cut),
                              'old_prefix_nodes': prefix, 'verification_branch_hashes': splits})
    return {'ternary_levels': profile.ternary_levels, 'kind': kind, 'n': n,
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
    assert args.history_capacity > 0 and all(n > 1 for n in args.lengths)
    files = [HERE/'model.py', HERE/'screen.py', HERE/'test_screen.py',
             HERE.parent/'hybrid_radix/model.py', HERE.parent/'radix_delayed/model.py',
             HERE.parent/'radix_delayed/mmb_reference.py']
    out = {'metadata': {
        'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'python': platform.python_version(),
        'git_head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=REPO, text=True).strip(),
        'git_status': subprocess.check_output(['git', 'status', '--short'], cwd=REPO, text=True),
        'scope': 'exact symbolic layer inventories and logical proof costs; no runtime benchmark',
        'history_scope': 'all checkpoints, distinct indexed leaves, exact child-identity interning',
        'historical_sampling': 'same three seeds and 768 queries as the preceding hybrid screen',
        'source_sha256': {str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
    }, 'inventories': [], 'queries': []}
    for levels in range(5):
        profile = model.Profile(levels)
        for kind in KINDS:
            pool = Inventory(profile)
            for n in range(1, args.history_capacity+1):
                pool.include(n, kind)
            row = pool.result(args.history_capacity, kind)
            out['inventories'].append(row)
            print('history', levels, kind, row['distinct_trees_in_all_history'], flush=True)
    for n in args.lengths:
        historical = historical_queries(n)
        for levels in range(5):
            for kind in KINDS:
                out['queries'].append(query_profile(n, model.Profile(levels), kind, historical))
        print('queries', n, flush=True)
    out['metadata']['finished_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(out, indent=2)+'\n')


if __name__ == '__main__':
    main()
