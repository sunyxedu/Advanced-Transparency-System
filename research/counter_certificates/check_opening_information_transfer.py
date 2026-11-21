"""Exhaust interval disclosures, exact within-shard entropy counts and disjoint probe charging."""

from fractions import Fraction
from itertools import combinations
import json
from random import Random

from opening_information_transfer import Layout,expectations,gap_cells,transfer_windows


def shapes(v):
    def compositions(n):
        if n == 0:
            yield ()
        for first in range(1,n+1):
            for tail in compositions(n-first):
                yield (first,*tail)
    for s in range(v+1):
        for ds in compositions(v-s):
            yield Layout(s,ds)


def geometry():
    checks = 0
    for v in range(2,6):
        for layout in shapes(v):
            native = [set(layout.siblings(i)) for i in range(1 << v)]
            for a,z,b in combinations(range(1 << v),3):
                q,depth,start,end = layout.isolate(a,z,b)
                assert (depth,start,end) in native[q] and a < start <= z < end <= b
                if layout.shard(a) == layout.shard(b):
                    assert depth > layout.shard_bits
                checks += 1
    return checks


def exact():
    checks = 0
    for counts in ((8,),(2,0,4),(1,4,1,3),(0,2,1,1,1)):
        shards = [i for i,k in enumerate(counts) for _ in range(k)]
        for l in range(1,5):
            for r in range(1,min(5,len(shards)-l)+1):
                num = gaps = runs = 0
                for which in combinations(range(len(shards)),l+r):
                    for updates in combinations(which,l):
                        num += 1
                        types = [int(i in updates) for i in which]
                        for j in range(1,len(which)):
                            if shards[which[j-1]] != shards[which[j]]:
                                continue
                            runs += types[j-1:j+1] == [1,0]
                            if j >= 2 and shards[which[j-2]] == shards[which[j]]:
                                gaps += types[j-2:j+1] == [0,1,0]
                assert expectations(counts,l,r) == (Fraction(gaps,num),Fraction(runs,num))
                checks += num
    return checks


def charge():
    checks = 0
    for e,b,r in ((33,1,1),(64,4,2),(169,14,5),(509,17,3),(1001,16,4)):
        seen = set()
        for lo,mid,hi in transfer_windows(e,b,r):
            assert (hi-mid)*r >= (mid-lo)*b
            for writer in range(lo,mid):
                for read in range(mid,hi):
                    edge = writer,read
                    assert edge not in seen
                    seen.add(edge)
        checks += len(seen)
    return checks


def one_ledger():
    layout = Layout(3,(2,2,4))
    d = 1 << layout.bits
    b,r,e = 16,4,64
    indexed = list(range(d))
    Random(1803).shuffle(indexed)
    u = [indexed[i*(b+r):i*(b+r)+b] for i in range(e)]
    q = [indexed[i*(b+r)+b:(i+1)*(b+r)] for i in range(e)]
    result = {}
    for lo,mid,hi in transfer_windows(e,b,r):
        l = b*(mid-lo)
        left = sum(u[lo:mid],[])
        right = sum(q[mid:hi],[])[:l]
        cells = gap_cells(layout,left,right)
        counted = result.setdefault(mid-lo,[0,0,0])
        counted[0] += 1
        counted[1] += len(cells)
        counted[2] += sum(dep > layout.shard_bits for _,_,dep,_,_ in cells)
        for target,_,_,start,end in cells:
            assert [i for i in left if start <= i < end] == [target]
    return result


if __name__ == "__main__":
    print(json.dumps(dict(actual_sibling_checks=geometry(),enumerated_rank_words=exact(),
                          disjoint_probe_epoch_pairs=charge(),example_windows_gaps_local=one_ledger()),indent=2))
