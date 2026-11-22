"""Audit the native forward-hash optimum for many original RFC heads and selected records."""

from functools import cache
import json

from binary_batch_cost import minimax_internal_hashes
from rank_page_cover import split_size


@cache
def children(node):
    start, end = node
    middle = start + split_size(end - start)
    return (start, middle), (middle, end)


@cache
def branches(node):
    if node[1] - node[0] == 1:
        return frozenset()
    left, right = children(node)
    return frozenset((node,)) | branches(left) | branches(right)


def terminal(node, position, known_equations):
    while node in known_equations:
        left, right = children(node)
        node = left if position < right[0] else right
    return node


def best_witness(n, b, k):
    if not k:
        return b
    suffixes = [0]
    rest = n
    while rest.bit_count() > 1:
        rest -= split_size(rest)
        if rest.bit_count() > 1 and rest <= n-k:
            suffixes.append(rest)
    cases = [(n-k-s, int(s > 0) + (n-k-s).bit_count()) for s in suffixes]
    ordinary = min(value for _, value in cases)
    if not b:
        return ordinary
    candidate = max(0, b+1-k, ordinary)
    available = [value-1 for prefix, value in cases if prefix]
    if available:
        candidate = min(candidate, max(0, b-k, min(available)))
    return candidate


def worst_witness(n, b, k):
    if not (b or k):
        return 0
    if not k and b >= n//2:
        return n-1
    return minimax_internal_hashes(n, min(n,b+k)) + 1-k


@cache
def extreme_work(n, b, k, maximum):
    if n == 1:
        return 0
    m = split_size(n)
    select = max if maximum else min
    best = select(extreme_work(m, a, i, maximum) + extreme_work(n-m, b-e-a, k-i, maximum) + b-e-a
                  for e in (0, 1) for a in range(m) if 0 <= b-e-a < n-m
                  for i in range(m+1) if 0 <= k-i <= n-m)
    return int(bool(b or k)) + best


def free_dag_minima(n, heads, record, nodes):
    """Try arbitrary checked equations. A common positional node connects two released views."""
    free = {(0,t) for t in heads} | {(q,q+1) for q in record}
    best_words = best_work = 2**31
    for mask in range(1 << len(nodes)):
        on = {node for i,node in enumerate(nodes) if mask >> i & 1}
        frontier = set()
        for p in range(n):
            claims = {terminal((0,t),p,on) for t in heads if p<t}
            if p in record:
                claims.add((p,p+1))
            if len(claims) != 1:
                break
            frontier.update(claims)
        else:
            best_words = min(best_words, len(frontier-free))
            best_work = min(best_work, len(on))
    return best_words, best_work


def run():
    requests = cardinalities = arbitrary_dags = 0
    for n in range(1,9):
        full = branches((0,n))
        extrema = {}
        for bm in range(1 << (n-1)):
            cuts = {t for t in range(1,n) if bm >> (t-1) & 1}
            heads = cuts | {n}
            all_nodes = tuple(set().union(*(branches((0,t)) for t in heads)))
            for qm in range(1 << n):
                record = {p for p in range(n) if qm >> p & 1}
                eq = {(a,b) for a,b in full if any(a<t<b for t in cuts) or any(a<=p<b for p in record)}
                leaves = {terminal((0,n),p,eq) for p in range(n)}
                free = {(q,q+1) for q in record} | {(0,t) for t in heads}
                words = len(leaves-free)
                work = len(eq) + sum(t.bit_count()-1 for t in cuts)
                key = len(cuts), len(record)
                lo, hi, low_work, high_work = extrema.get(key, (words, words, work, work))
                extrema[key] = min(lo,words), max(hi,words), min(low_work,work), max(high_work,work)
                if n <= 5:
                    assert (words, work) == free_dag_minima(n, heads, record, all_nodes)
                    arbitrary_dags += 1
                requests += 1
        for (b,k), values in extrema.items():
            assert values == (best_witness(n,b,k), worst_witness(n,b,k),
                              extreme_work(n,b,k,False), extreme_work(n,b,k,True))
            cardinalities += 1
    return dict(head_position_requests=requests, mixed_cardinality_extrema=cardinalities,
                arbitrary_parent_equation_minima=arbitrary_dags)


if __name__ == "__main__":
    print(json.dumps(run(),sort_keys=True))
