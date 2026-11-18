"""Independently enumerate global space/time allocations and apply the selected rational ratio to real proofs."""

from fractions import Fraction
import json

from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path
from rfc_consistency_budget import minimum_ratio, popcounts_through
from rfc_consistency_cache import SuffixCache


def allocations(n, allowance):
    options = {(0,0):Fraction(0)}
    for end in range(1,n+1):
        last = end.bit_count()-1
        local = []
        for mask in range(1 << max(0,last-1)):
            depths = [j for j in range(1,last) if mask & (1 << (j-1))] + [last]
            ratio = max((Fraction(max(0,next(t for t in depths if t>=j)-j-allowance),1 if j==1 else j+1)
                         for j in range(1,last)),default=Fraction(0))
            local.append((len(depths)-1,last-depths[0],ratio))
        new = {}
        for (words,prep),old_ratio in options.items():
            for k,h,r in local:
                slot = (words+k,prep+h)
                cost = max(old_ratio,r)
                if slot not in new or cost<new[slot]:
                    new[slot] = cost
        options = new
    return options


def brute():
    checked = 0
    for n in (0,7,23,31,38,47):
        for b in (0,1,3):
            opts = allocations(n,b)
            top = max(p for _,p in opts)
            count = max(w for w,_ in opts)
            for available in range(count+1):
                for build in (0,top//4,top//2,top):
                    want = min(r for (w,p),r in opts.items() if w<=available and p<=build)
                    got = minimum_ratio(n,available,mirror_joins=build,allowance=b)
                    assert got.ratio==want and got.digests<=available and got.mirror_joins<=build
                    checked += 1
    return checked


def actual():
    n = 1023
    limit = minimum_ratio(n, 2*n)
    assert limit.ratio.denominator>1
    summaries = [0]*(n.bit_length()+1)
    cache = SuffixCache(limit.ratio)
    tree = Directory(TreeHash,True)
    checked = 0
    for size in range(1,n+1):
        tree.append_leaf(TreeHash.leaf(size.to_bytes(4,'big')))
        summaries[size.bit_count()] += 1
        cache.publish(size,[p for p in reversed(tree.peaks) if p is not None])
        original = tree.at(size)
        view = cache.cut(size,original.subroot)
        for p in {0,1,size//2,size-1,size}:
            path = view.consistency(p)
            assert path==consistency_path(original,p) and view.fresh<=limit.ratio*len(path)
            checked += 1
    assert (cache.stored,cache.hashes)==(limit.digests,limit.mirror_joins)
    assert tuple(summaries)==popcounts_through(n)
    return checked


if __name__=='__main__':
    rows = []
    for n in (2**18, 10**9+7, 2**40):
        assert sum(popcounts_through(n))==n
        for cap in (n//2,n,2*n,4*n):
            cost = minimum_ratio(n,cap)
            rows.append(dict(n=n,cap=cap,ratio=str(cost.ratio),extra_digests=cost.digests,mirror_joins=cost.mirror_joins))
    print(json.dumps(dict(global_allocations=brute(), generated_proofs=actual(), budgets=rows),sort_keys=True))
