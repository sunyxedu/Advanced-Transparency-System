"""Check bounded reads, one voluntary split and the underlying bank independently."""

from collections import Counter
from hashlib import sha256
from itertools import product
from random import Random

from budgeted_phase_splice import advance, bounded_coarsest, one_cut
from ordered_catalog_splice import aligned_end, balanced, coarsest, leaf, parent
from posting_block_catalog import advance as canonical


def end(nodes):
    cursor = 0
    for v in nodes:
        cursor = aligned_end(cursor,v.head.height)
    return cursor


def random_tree(nodes,rng):
    if len(nodes) <= 1: return nodes[0]
    i = rng.randrange(1,len(nodes))
    return parent(random_tree(nodes[:i],rng),random_tree(nodes[i:],rng))


def check():
    rng = Random(88073)
    totals = Counter()
    for _ in range(900):
        n = rng.randrange(2,23)
        rows = [leaf(bytes([65+i]),i,sha256(bytes([i])).digest()) for i in range(n)]
        bits = [rng.randrange(2) for i in range(n)]
        if bits.count(0) in (0,n): continue
        left = random_tree([x for x,side in zip(rows,bits) if side==0],rng)
        right = random_tree([x for x,side in zip(rows,bits) if side==1],rng)
        base = [node for _,node in coarsest(left,right)]
        needed = 2*len(base)-2
        exact = bounded_coarsest(left,right,needed,Counter())
        assert base==exact
        if needed > 2:
            assert bounded_coarsest(left,right,needed-1,Counter()) is None
        for height in range((n-1).bit_length(),max(left.head.height,right.head.height)+4):
            allowed = 1 << height
            options = []
            for i,v in enumerate(base):
                if v.left is not None:
                    refined = [*base[:i],v.left,v.right,*base[i+1:]]
                    if end(refined)<=allowed: options.append(refined)
            got,cost = one_cut(base,height,totals)
            if end(base)<=allowed: assert got==base and cost==0
            elif options: assert got==options[0] and cost==1
            else: assert got is None
            totals["one_cut_tests"] += 1
    for seq in [*product(range(3),repeat=6),*product(range(2),repeat=8),
                *(rng.choices(range(5),k=41) for _ in range(75))]:
        rows = [leaf(bytes([65+k]),p,sha256(bytes([p])).digest()) for p,k in enumerate(seq)]
        peaks,stats = advance([],Counter(),rows)
        canonical_peaks,_,_ = canonical([],{},rows)
        assert all([(i,v.head.digest) for i,v in cell.pieces] == [(i,v.head.digest) for i,v in ref.pieces]
                   for cell,ref in zip(peaks,canonical_peaks,strict=True))
        counts = Counter()
        split = len(rows)//2
        partial,_ = advance([],counts,rows[:split])
        finished,_ = advance(partial,counts,rows[split:])
        assert [v.root.head.digest for v in finished] == [v.root.head.digest for v in peaks]
        assert stats["query_joins"] <= stats["canonical_query_join_budget"]
        assert stats["coarsest_node_reads"] <= 2*stats["bank_entries_read"]-2*stats["merge_count"]
        assert all(c.root.head.height <= (c.root.head.n-1).bit_length()+1 for c in peaks)
        totals["calendars"] += 1
    return totals


if __name__=="__main__":
    print(check())
