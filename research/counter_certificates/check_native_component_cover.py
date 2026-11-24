"""Prove or bracket minimum native component anchors on the captured old map roots."""

import argparse
from itertools import combinations
from hashlib import sha256
import json
from pathlib import Path

from native_component_cover import options, solve, verify
from native_component_routes import Components
from vindex_dated_plan import NativePlan


OUT = Path('tmp/native-component-cover-2026-11-24')
OLD = Path('tmp/trillian-external-audit-2026-11-23')
CASES = {'go': Path('tmp/vindex-stateless-map-2026-11-24/native'),
         'go49152': OLD/'go49152'/'dated', 'sabre': OLD/'sabre8192'/'dated', 'argon': OLD/'argon24576'/'dated'}


def gadget(sets, *, common_leaves=False):
    """Immutable binary terms, optionally with all named leaves in every root."""
    children = []
    intern = {}
    primitive = -1

    def leaf():
        nonlocal primitive
        primitive -= 1
        return primitive

    def node(x, y):
        if (x,y) not in intern:
            intern[x,y] = len(children)
            children.append((x, y))
        return intern[x,y]

    copies = {}
    roots = []
    for members in sets:
        shared = node(leaf(), leaf())
        for element in members:
            right = node(leaf(), leaf())
            copies.setdefault(element, []).append(node(shared, right))
    for nodes in copies.values():
        for a, b in zip(nodes, nodes[1:]):
            roots.append(node(a,b))
        roots.append(node(nodes[0], leaf()))
    def members(v):
        if v < 0:
            return [v]
        a,b = children[v]
        return members(a) + members(b)
    if common_leaves:
        for _ in range(4):
            leaf()
        all_leaves = set(range(primitive, -1))
        attached = []
        for old in roots:
            # Fill in inverse creation order: an original forward two-leaf
            # incidence term cannot accidentally occur in this filler trie.
            rem = sorted(all_leaves.difference(members(old)))
            parts = []
            start = 0
            if len(rem) % 2:
                parts.append(node(node(rem[0],rem[1]),rem[2]))
                start = 3
            parts.extend(node(rem[i],rem[i+1]) for i in range(start, len(rem), 2))
            while len(parts) > 1:
                paired = [node(a,b) for a,b in zip(parts[::2], parts[1::2])]
                parts = paired + (parts[-1:] if len(parts)%2 else [])
            root = node(old, parts[0])
            names = members(root)
            if len(names) != len(all_leaves) or set(names) != all_leaves:
                raise ValueError('a registered leaf changed between roots')
            attached.append(root)
        roots = attached
    digest = {v: sha256(b'\0'+(-v).to_bytes(4, 'big')).digest() for v in range(primitive, -1)}
    for i,(a,b) in enumerate(children):
        digest[i] = sha256(b'\1'+digest[a]+digest[b]).digest()
    if len(set(digest.values())) != len(digest):
        raise ValueError('native structural hash alias')
    j = len(children)
    def remap(v):
        return j-1-v
    return Components([tuple(remap(v) for v in pair) for pair in reversed(children)], map(remap, roots))


def exhaustive():
    universe = {0, 1, 2}
    subsets = [set(s) for n in (1,2,3) for s in combinations(universe, n)]
    tests = 0
    for count in range(1, len(subsets) + 1):
        for family in combinations(subsets, count):
            if set.union(*family) != universe:
                continue
            old = next(k for k in range(1, count+1)
                       if any(set.union(*f) == universe for f in combinations(family, k)))
            for shared in (False, True):
                comp = gadget(family, common_leaves=shared)
                rows = options(comp, 1)
                possible = sorted(set().union(*rows.values()))
                actual = next(k for k in range(len(possible)+1)
                              if any(all(set(c).intersection(vs) for vs in rows.values()) for c in combinations(possible, k)))
                if actual != old:
                    raise ValueError('native immutable terms change original cover optimum')
                tests += 1
    return tests


def nonlinear():
    """Max successful fibre size for any adaptive one-source oracle, by brute force."""
    width, public = 3, 3
    full = (1 << (1 << width)) - 1
    half = [sum(1 << x for x in range(1 << width) if x & (1 << i)) for i in range(width)]
    fixed = [sum(1 << v for v in range(width) if not (f & half[v]) or not (f & (full ^ half[v])))
             for f in range(full+1)]
    arcs = [(s, t) for s in range(width+1) for t in range(width) if s != t]
    cases = families = 0
    for graph in range(1 << len(arcs)):
        steps = [0] * (width+1)
        for i,(s,t) in enumerate(arcs):
            if graph & (1 << i):
                steps[s] |= 1 << t

        def reach(c):
            result = c | steps[public]
            for i in range(width):
                if c & (1 << i):
                    result |= steps[i]
            return result

        closure = list(range(1 << width))
        for _ in range(width):
            closure = list(map(reach, closure))
        if closure[0] != (1 << width) - 1:
            continue
        families += 1
        closure = list(range(1 << width))
        serves = fixed.copy()
        for budget in range(width+1):
            for demand in range(1, 1 << width):
                price = min(s.bit_count() for s, ball in enumerate(closure) if not demand & ~ball)
                actual = max(f.bit_count() for f in range(1, full+1) if not demand & ~serves[f])
                if actual != 1 << (width-price):
                    raise ValueError('nonlinear zero-error advice has different exact maximum fibre')
                cases += 1
            closure = list(map(reach, closure))
            next_serves = fixed.copy()
            for f in range(1, full+1):
                possible = reach(fixed[f]) & ~fixed[f]
                for v in range(width):
                    if possible & (1 << v):
                        # An actual query chooses its own next native call. Both
                        # possible oracle replies must retain a successful policy.
                        next_serves[f] |= serves[f & half[v]] & serves[f & (full ^ half[v])]
            serves = next_serves
    return families, cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', nargs='*', metavar='CASE')
    parser.add_argument('--budgets', type=int, nargs='+', default=(1, 4))
    parser.add_argument('--seconds', type=float, default=30)
    parser.add_argument('--verify-only', action='store_true')
    parser.add_argument('--out', type=Path, default=OUT)
    args = parser.parse_args()
    if not args.cases:
        print('set-cover gadget instances', exhaustive())
        print('reachable gauge graphs and exact maximum nonlinear fibres', nonlinear())
    for case in args.cases:
        plan = NativePlan(CASES[case])
        comp = Components(plan.pairs, (x-1 for x in plan.root_ids))
        args.out.mkdir(parents=True, exist_ok=True)
        for budget in args.budgets:
            path = args.out/f'{case}-{budget}.json'
            if args.verify_only:
                result = json.loads(path.read_text())
            else:
                result = solve(comp, budget, args.seconds)
                result.update(history=plan.identity.hex(), budget=budget, roots=[h.hex() for h in plan.roots])
                temp = path.with_suffix('.new')
                temp.write_text(json.dumps(result, separators=(',', ':')) + '\n')
                temp.replace(path)
            if result['history'] != plan.identity.hex() or result['roots'] != [h.hex() for h in plan.roots] or result['budget'] != budget:
                raise ValueError('certificate belongs to a different original root history')
            lo, hi = verify(comp, budget, result)
            if lo == hi and hi:
                damaged = dict(result, anchors=result['anchors'][1:], upper=hi-1)
                try:
                    verify(comp, budget, damaged)
                except ValueError:
                    pass
                else:
                    raise ValueError('missing an optimal native anchor passed')
            print(case, budget, 'baseline', result['details']['tree'], 'optimal interval', lo, hi,
                  'disjoint demands', len(result['packing']), result['packing_upper'], flush=True)


if __name__ == '__main__':
    main()
