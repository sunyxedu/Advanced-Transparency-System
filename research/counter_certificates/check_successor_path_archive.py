"""Independent archive enumeration and colored-slot reductions inside genuine chronological point arrays."""

from itertools import combinations, product
from random import Random

from ct_cold_disclosure import TreeHash
from rank_page_cover import split_size
from single_successor_index import Index
from successor_path_archive import PathChoices, dump, load, native_depth, needed_words, retain, stop


def shape(n, a=0, depth=0):
    yield a,n,depth
    if n > 1:
        cut = split_size(n)
        yield from shape(cut,a,depth+1)
        yield from shape(n-cut,a+cut,depth+1)


def indexed_slots(sets, quota, stem, universal=False):
    """Build one positive, a choice for every incident slot, and an ineligible later terminal per key."""
    colors = sorted({c for group in sets for c in group})
    markers = list(range(max(colors)+1,max(colors)+1+len(sets)))
    neutral = markers[-1]+1
    slot = 4 << stem
    base = slot * (1 << (len(sets)-1).bit_length())
    names = [neutral]*(4*base)
    keys = colors+markers
    for i,key in enumerate(keys):
        names[i] = names[2*base+i] = key
    for j,group in enumerate(sets):
        start = base + j*slot
        names[start:start+len(group)] = group
        names[start+slot//2:start+slot//2+quota+1] = [markers[j]]*(quota+1)
    if universal:
        # Every padding key occurs once, so its compulsory terminal covers every old right boundary.
        names = [neutral+1+p if k == neutral or p < base or p >= 2*base else k for p,k in enumerate(names)]
    raw = [p.to_bytes(8,'big') for p in range(len(names))]
    index = Index(sorted((k,p,TreeHash.leaf(raw[p])) for p,k in enumerate(names)))
    offset = int(not universal)
    options = {k:tuple(stop(index,k,offset+r) for r in range(quota+1)) for k in keys}
    assert all(len(index.by_key[k]) == quota+1+2*offset for k in keys)
    if universal:
        remaining = []
        for k, ps in index.by_key.items():
            for r in range(len(ps)+1):
                allowed = tuple(stop(index,k,j) for j in range(r,min(len(ps),r+quota)+1))
                if not any(tree==1 for tree,_ in allowed):
                    remaining.append(allowed)
        assert set(remaining) == set(options.values())
        selected = {option[0] for option in options.values()} | {(1,i) for i in range(index.term.count)}
        tables = retain(index,selected)
        archive = dump(selected,tables)
        picks, reopened = load(archive,(index.occ.count,index.term.count))
        assert selected==picks and all(a.words==b.words for a,b in zip(tables,reopened))
    assert all(all(t == 0 and base <= i < 2*base for t,i in choices) for choices in options.values())
    return (len(names),),[options[k] for k in colors],[options[k] for k in markers]


def gadget_cost(sets, quota, stem):
    sizes, groups, markers = indexed_slots(sets,quota,stem)
    assert indexed_slots(sets,quota,stem,universal=True) == (sizes,groups,markers)
    skeleton = set(group[0] for group in markers)
    fixed = len(needed_words(sizes,skeleton))
    paths = {p:needed_words(sizes,[p]) - needed_words(sizes,skeleton) for group in groups for p in group}
    cheapest = min(len(set().union(*(paths[p] for p in candidate))) for candidate in product(*groups))
    for choices in product(*markers):
        assert len(needed_words(sizes,choices)) == fixed
    if quota == 1:
        instance = PathChoices(sizes,[*groups,*markers])
        solution = instance.solve()
        assert solution.twice_lower <= 2*(fixed+cheapest) <= 2*solution.words
    return cheapest


def main():
    for n in range(1,301):
        for a,w,d in shape(n):
            assert native_depth(n,a,w) == d
    rng = Random(871233)
    cases = 0
    for n in range(1,13):
        sizes = (n, 3)
        universe = [(0,i) for i in range(n)] + [(1,i) for i in range(3)]
        for _ in range(23):
            groups = [rng.sample(universe,rng.choice([1,2])) for _ in range(rng.randrange(1,9))]
            model = PathChoices(sizes,groups)
            result = model.solve()
            assert len(needed_words(sizes,result.points)) == result.words and all(result.points.intersection(g) for g in groups)
            optimum = min(len(needed_words(sizes,set(p))) for p in product(*groups))
            assert result.twice_lower <= 2*optimum and result.words <= 2*optimum
            cases += 1
    # In K4 the six edge colors each occur twice in their endpoint slots.
    edges = list(combinations(range(4),2))
    slots = [[i for i,e in enumerate(edges) if v in e] for v in range(4)]
    for stem in (2,3,6):
        assert 3*(stem+2) <= gadget_cost(slots,1,stem) <= 3*(stem+5)
    # Two regular exact-cover instances on six elements, one YES and one NO.
    allsets = list(combinations(range(6),3))
    examples = {}
    for sets in combinations(allsets,6):
        if all(sum(c in row for row in sets)==3 for c in range(6)):
            yes = any(not set(a).intersection(b) for a,b in combinations(sets,2))
            examples[yes] = sets
        if len(examples)==2:
            break
    assert len(examples)==2
    for yes, sets in examples.items():
        assert (gadget_cost(sets,2,2)==14) == yes
    print(cases, 'archive optima, all RFC subtree depths to 300, three cubic and two restricted triple-cover reductions')


if __name__ == '__main__':
    main()
