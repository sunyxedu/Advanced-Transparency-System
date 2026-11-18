"""Compare the calendar solver to exhaustive schedules and a materialized two-root hash DAG."""

from hashlib import sha256
from itertools import combinations

from ct_cold_disclosure import TreeHash
from joint_publication_cost import charge, optimal, path_union
from rank_page_cover import split_size


def calendars(length):
    if length == 0:
        yield ()
        return
    for count in range(length):
        for middle in combinations(range(1,length),count):
            yield middle+(length,)


def worst_inputs(start, height, n):
    keys = 1 << height
    raw = [TreeHash.leaf(i.to_bytes(8,"big")) for i in range(start+n)]
    updates = [int(format(i % keys, f"0{max(1,height)}b")[::-1],2) for i in range(n)]
    return raw, updates


def physical(start, height, cuts):
    # Supply the full old prefix and old map once; subsequent roots reuse every expression.
    raw, updates = worst_inputs(start,height,cuts[-1] if cuts else 0)
    seen_raw, seen_map = {}, {}
    def join(seen, tag, left, right):
        pair = left,right
        if pair not in seen:
            seen[pair] = sha256(tag+left+right).digest()
        return seen[pair]
    def tree(rows, seen, tag):
        if len(rows) == 1:
            return rows[0]
        k = split_size(len(rows))
        return join(seen,tag,tree(rows[:k],seen,tag),tree(rows[k:],seen,tag))
    leaves = [sha256(b"init"+i.to_bytes(8,"big")).digest() for i in range(1 << height)]
    tree(raw[:start],seen_raw,b"\x01")
    tree(leaves,seen_map,b"map-node")
    old_counts = len(seen_raw),len(seen_map)
    last = 0
    for end in cuts:
        for i in range(last,end):
            leaves[updates[i]] = sha256(b"change"+raw[start+i]).digest()
        tree(raw[:start+end],seen_raw,b"\x01")
        tree(leaves,seen_map,b"map-node")
        last = end
    return len(seen_raw)-old_counts[0],len(seen_map)-old_counts[1]


def test():
    plans = traces = 0
    for height in range(4):
        for start in (1 << height, (1 << height)+3):
            for n in range(10):
                costs = []
                for cuts in calendars(n):
                    pair = charge(start,height,cuts)
                    assert physical(start,height,cuts) == pair
                    actual_gap = max((end-old for end,old in zip(cuts,(0,*cuts))),default=0)
                    costs.append((actual_gap,sum(pair)))
                    traces += 1
                for gap in range(1,n+3):
                    plan = optimal(start,height,n,gap,keep_cuts=True)
                    assert sum(charge(start,height,plan.cuts)) == plan.hashes
                    assert all(0 < j-i <= gap for i,j in zip((0,*plan.cuts),plan.cuts))
                    assert (plan.cuts[-1] if plan.cuts else 0) == n
                    assert plan.hashes == min(c for g,c in costs if g<=gap)
                    assert optimal(start,height,n,gap).hashes == plan.hashes
                    plans += 1
    for height in range(13):
        d = 1 << height
        for r in range(height+1):
            g, m = 1 << r, 1 << (height-r)
            expected = d + m*(height-r)//2 + m*path_union(height,g)
            assert expected == optimal(d,height,d,g).hashes
            assert expected == sum(charge(d,height,range(g,d+1,g)))
    return dict(exact_hash_dags=traces,exhaustively_optimal_plans=plans,dyadic_sizes=91,
                example_1024_keys_gap_16=charge(1024,10,range(16,1025,16)))


if __name__ == "__main__":
    print(test())
