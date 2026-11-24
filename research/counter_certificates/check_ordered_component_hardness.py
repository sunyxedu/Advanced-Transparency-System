"""Set cover in two ordered native tree shapes on the same registered keys."""

from hashlib import sha256
from itertools import combinations
import json

from native_component_cover import options
from native_component_routes import Components


def original(family, budget):
    if budget < 1:
        raise ValueError('the reduction requires positive native work')
    width = budget + 1
    slots = 4 * width
    children, leaf_keys, digests, intervals, intern = [], {}, {}, {}, {}
    roots = []

    def leaf(slot):
        v = -1 - len(leaf_keys)
        leaf_keys[v] = slot
        intervals[v] = (slot, slot+1)
        digests[v] = sha256(b'\0' + slot.to_bytes(4,'big') + (-v).to_bytes(4,'big')).digest()
        return v

    def join(a, b):
        if intervals[a][1] != intervals[b][0]:
            raise ValueError('native join crossed registered key order')
        if (a,b) not in intern:
            i = len(children)
            intern[a,b] = i
            children.append((a,b))
            intervals[i] = (intervals[a][0], intervals[b][1])
            digests[i] = sha256(b'\1'+digests[a]+digests[b]).digest()
        return intern[a,b]

    def comb(start):
        root = leaf(start)
        for pos in range(start+1, start+width):
            root = join(root, leaf(pos))
        return root

    elements = {}
    first = {}
    for members in family:
        left = comb(0)
        for e in sorted(members):
            occurrence = join(left, comb(width))
            if e not in elements:
                elements[e] = join(comb(2*width), comb(3*width))
                first[e] = occurrence
            roots.append(join(occurrence, elements[e]))
    for e in sorted(elements):
        # Retain all registered keys. The filler triple generates one extra
        # demand already within one native call of known primitive operands.
        exposed = join(first[e], leaf(2*width))
        start = 2*width+1
        filler = join(join(leaf(start), leaf(start+1)), leaf(start+2))
        for pos in range(start+3, slots, 2):
            filler = join(filler, join(leaf(pos), leaf(pos+1)))
        roots.append(join(exposed, filler))
    if any(intervals[v] != (0,slots) for v in roots) or len(set(digests.values())) != len(digests):
        raise ValueError('incorrect ordered-root coverage or real digest alias')
    size = len(children)
    return Components([(size-1-a,size-1-b) for a,b in reversed(children)], (size-1-v for v in roots))


def main():
    universe = {0,1,2}
    choices = [set(s) for n in (1,2,3) for s in combinations(universe,n)]
    tested = {}
    for budget in (1,2,4):
        cases = 0
        for n in range(1, len(choices)+1):
            for fam in combinations(choices,n):
                if set.union(*fam) != universe:
                    continue
                optimum = next(k for k in range(1,n+1)
                               if any(set.union(*selected) == universe for selected in combinations(fam,k)))
                comp = original(fam, budget)
                rows = options(comp, budget)
                # Equality follows by exhaustive checking below optimum and
                # explicitly finding a native anchor cover at optimum.
                candidates = sorted(set().union(*rows.values()))
                price = next(k for k in range(optimum+1)
                             if any(all(set(a).intersection(r) for r in rows.values())
                                    for a in combinations(candidates, k)))
                if price != optimum or len(rows) != len(universe):
                    raise ValueError('distance-budgeted native gadget differs from its set cover')
                cases += 1
        tested[budget] = dict(families=cases, fixed_registered_keys=4*(budget+1))
    print(json.dumps(tested))


if __name__ == '__main__':
    main()
