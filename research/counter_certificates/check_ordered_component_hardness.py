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


def canonical(family, budget):
    """Canonical printable-name Patricia snapshots before and after just one key birth."""
    from vindex_external_audit import bit, mpt_join, mpt_leaf, split

    width = budget+1
    new_slot = 4*width
    def skeleton(start):
        result = start
        for i in range(start+1, start+width):
            result = result, i
        return result
    shape = (((skeleton(0),skeleton(width)),new_slot), (skeleton(2*width),skeleton(3*width)))
    names = {}
    def assign(v, prefix):
        if isinstance(v,int):
            names[v] = prefix
        else:
            assign(v[0],prefix+b'A')
            assign(v[1],prefix+b'B')
    assign(shape, b'')
    width_bytes = max(map(len,names.values()))
    names = {i:k.ljust(width_bytes,b'A') for i,k in names.items()}
    children, leaf_data, bounds, digests, pairs, roots = [], {}, {}, {}, {}, []
    def leaf(i):
        v = -1-len(leaf_data)
        value = sha256((-v).to_bytes(4,'big')).digest()
        leaf_data[v] = names[i], value
        digests[v] = mpt_leaf(names[i],value)
        bounds[v] = (names[i],names[i])
        return v
    def join(a,b):
        test = split(bounds[a][0],bounds[b][1])
        if not (bounds[a][1] < bounds[b][0] and bit(bounds[a][1],test)==0 and bit(bounds[b][0],test)==1):
            raise ValueError('intended node is not a canonical original Patricia split')
        if (a,b) not in pairs:
            v = len(children)
            pairs[a,b] = v
            children.append((a,b))
            bounds[v] = (bounds[a][0],bounds[b][1])
            digests[v] = mpt_join(test,digests[a],digests[b])
        return pairs[a,b]
    def base(start):
        root = leaf(start)
        for pos in range(start+1,start+width):
            root = join(root,leaf(pos))
        return root
    elements, first = {}, {}
    for row in family:
        l = base(0)
        for e in sorted(row):
            p = join(l,base(width))
            if e not in first:
                first[e] = p
                elements[e] = join(base(2*width),base(3*width))
            roots.append(join(p,elements[e]))
    initial = len(roots)
    inserted = leaf(new_slot)
    roots.extend(join(join(first[e],inserted),elements[e]) for e in sorted(elements))
    def values(v):
        if v < 0:
            return [leaf_data[v]]
        a,b = children[v]
        return values(a)+values(b)
    def rehash(items):
        if len(items) == 1:
            return mpt_leaf(*items[0])
        test = split(items[0][0],items[-1][0])
        at = next(i for i,(key,_) in enumerate(items) if bit(key,test))
        return mpt_join(test,rehash(items[:at]),rehash(items[at:]))
    for i,v in enumerate(roots):
        raw = values(v)
        expected = set(names.values()) - ({names[new_slot]} if i < initial else set())
        if [key for key,_ in raw] != sorted(expected) or rehash(sorted(raw)) != digests[v]:
            raise ValueError('from-scratch original name/value map has a different root')
    if len(set(digests.values())) != len(digests):
        raise ValueError('unexpected canonical native hash alias')
    n = len(children)
    return Components([(n-1-a,n-1-b) for a,b in reversed(children)],(n-1-v for v in roots))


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
                for builder in (original, canonical):
                    comp = builder(fam, budget)
                    rows = options(comp, budget)
                    # Check every smaller cardinality and exhibit a native
                    # cover at the set system's optimum.
                    candidates = sorted(set().union(*rows.values()))
                    price = next(k for k in range(optimum+1)
                                 if any(all(set(a).intersection(r) for r in rows.values())
                                        for a in combinations(candidates, k)))
                    if price != optimum or len(rows) != len(universe):
                        raise ValueError('distance-budgeted native gadget differs from its set cover')
                cases += 1
        tested[budget] = dict(families_per_construction=cases, fixed_registered_keys=4*(budget+1),
                              canonical_after_one_birth=4*(budget+1)+1)
    print(json.dumps(tested))


if __name__ == '__main__':
    main()
