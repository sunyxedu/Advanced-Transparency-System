"""Finite contour lower bounds and native sorted SHA roots on an explicit sparse release calendar."""

import argparse
from bisect import bisect_left
from dataclasses import dataclass
from itertools import product
import json
from math import isqrt
from struct import pack, unpack

from binary_batch_cost import minimax_internal_hashes
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size


def next_prime(n):
    while any(n % k == 0 for k in range(2, isqrt(n)+1)):
        n += 1
    return n


def shifts(B, periods):
    p = next_prime(B)
    rows = [[((a*t+d) % p) % B for t in range(1,B+1)]
            for _ in range(periods) for a,d in product(range(p), repeat=2)]
    return p, rows


def field_incidence(B, p, period, b):
    """Compute the maximum pair-collision count over all choices of two offsets."""
    worst = 0
    for t in range(b):
        for u in range(t):
            histogram = [0] * b
            for row in period:
                histogram[(row[t]-row[u]) % b] += 1
            worst = max(worst, max(histogram))
    assert len(period) == p*p and p >= B >= b and worst * b <= 2*p*p
    return worst


def isolating_batch(n, b, slack):
    """One requested batch size forces this scale, even if each batch size may choose its own root."""
    assert n % b == 0 and b >= 2 and (b & (b-1)) == 0
    m, j = n//b, b.bit_length()-1
    k = 3*m//4
    price = lambda level: k*level+((n-1)>>level)
    actual = minimax_internal_hashes(n,k)
    assert price(j) == actual
    assert (price(j-1)-actual,price(j+1)-actual) == (m-k,k-m//2)
    assert min(price(level)-actual for level in range(n.bit_length()+1) if level != j) > slack
    return k


def deficit_dp(rows, b, slack):
    """Relax real contours to all nondecreasing columns of cumulative deficits."""
    side = slack*b+1
    states = list(product(range(side), repeat=b))
    values = [0] * len(states)
    prices = {}
    for shifts_row in rows:
        first = tuple(c % b for c in shifts_row[:b])
        if first not in prices:
            prices[first] = [len({(v+d) % b for v,d in zip(first,state,strict=True)}) for state in states]
        # A prefix minimum along each coordinate computes the cost of the best
        # predecessor whose deficits are at most the prospective new deficits.
        stride = 1
        for _ in range(b):
            for i in range(stride, len(values)):
                if (i//stride) % side:
                    values[i] = min(values[i], values[i-stride])
            stride *= side
        values = [old+price for old,price in zip(values,prices[first],strict=True)]
    return min(values)


def slow_deficit_dp(rows,b,slack):
    states = list(product(range(1+slack*b), repeat=b))
    values = {state:0 for state in states}
    for line in rows:
        values = {state:min(v for prev,v in values.items() if all(a<=b for a,b in zip(prev,state,strict=True)))+
                  len({(v+d)%b for v,d in zip(line[:b],state,strict=True)}) for state in states}
    return min(values.values())


@dataclass(frozen=True, slots=True)
class Node:
    digest: bytes
    size: int
    height: int
    first: bytes
    last: bytes
    left: object = None
    right: object = None


class Hashes:
    def __init__(self):
        self.calls = 0
        self.nodes = {}

    @staticmethod
    def leaf(raw):
        return Node(TreeHash.leaf(raw),1,0,raw,raw)

    def join(self, left, right):
        if left is None:
            return right
        if right is None:
            return left
        self.calls += 1
        pair = left.digest,right.digest
        node = self.nodes.get(pair)
        if node is None:
            node = Node(TreeHash.join(*pair),left.size+right.size,1+max(left.height,right.height),
                        left.first,right.last,left,right)
            self.nodes[pair] = node
        return node


class Stream:
    def __init__(self, hashes):
        self.hashes = hashes
        self.peaks = []

    def append(self,node):
        height = 0
        while self.peaks and self.peaks[-1][0] == height:
            node = self.hashes.join(self.peaks.pop()[1],node)
            height += 1
        self.peaks.append((height,node))

    def root(self):
        current = None
        for _, node in reversed(self.peaks):
            current = self.hashes.join(node,current)
        return current


def rfc(items,join):
    def subtree(at,count):
        if count < 2:
            return items[at] if count else None
        split = split_size(count)
        return join(subtree(at,split),subtree(at+split,count-split))
    return subtree(0,len(items))


def key(r, part, i):
    return pack(">III",r,part,i)


def cut_compare(root):
    counts = [0]*(root.height+1)
    stack = [root]
    while stack:
        node = stack.pop()
        if node.size > 1:
            counts[node.height] += 1
            stack.extend((node.left,node.right))
    above = []
    total = sum(counts)
    for c in counts:
        total -= c
        above.append(total)
    worst = (0,1)
    for k in range(1,root.size+1):
        work = min(k*j+x for j,x in enumerate(above))
        excess = work-minimax_internal_hashes(root.size,k)
        assert 0 <= excess <= k
        if excess > worst[0]:
            worst = (excess,k)
    return worst


def proof(node, chosen):
    if not any(node.first <= x <= node.last for x in chosen):
        return b"H"+node.digest
    if node.size == 1:
        return b"L"+node.first
    return b"B"+proof(node.left,chosen)+proof(node.right,chosen)


def query(root, keys, wanted):
    i = bisect_left(keys,wanted)
    if i < len(keys) and keys[i] == wanted:
        chosen = [wanted]
    else:
        chosen = keys[max(0,i-1):min(len(keys),i+1)]
    return proof(root,chosen)


def check_query(root,wanted,packet):
    r = Reader(packet)
    frontier = []
    def read():
        kind = r.take(1)
        if kind == b"H":
            frontier.append(None)
            return r.take(32)
        if kind == b"L":
            value = r.take(12)
            frontier.append(value)
            return TreeHash.leaf(value)
        require(kind == b"B","invalid sorted proof node")
        return TreeHash.join(read(),read())
    require(read() == root, "wrong sorted proof root")
    r.done()
    if wanted in frontier:
        return True
    if frontier[0] is not None and wanted < frontier[0]:
        return False
    if frontier[-1] is not None and frontier[-1] < wanted:
        return False
    for before, after in zip(frontier,frontier[1:]):
        if before is not None and after is not None and before < wanted < after:
            return False
    raise ValueError("missing adjacency or extreme in sorted proof")


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("invalid proof of a sorted lookup was accepted")


def old_perfect(root,B,gathered):
    stack = [root]
    while stack:
        node = stack.pop()
        if node.size > 1:
            if node.size <= B and node.size == 1 << node.height:
                a,tag,lo = unpack(">III",node.first)
                b,other,hi = unpack(">III",node.last)
                if a == b and tag == other == 1:
                    assert hi-lo+1 == node.size
                    gathered[node.size].add((a,lo))
            stack.extend((node.left,node.right))


def run(B,periods,slack):
    require(B in (2,4) and 1 <= periods <= 64 and slack in (0,1,2),"unsupported finite proof size")
    p, shift = shifts(B,periods)
    R,L = len(shift),B*B
    M = R*L
    exact, sparse, chrono = Hashes(),Hashes(),Hashes()
    raw_stream = Stream(chrono)
    gaps = [[] for _ in range(R)]
    gap_streams = [Stream(sparse) for _ in range(R)]
    old, old_roots = [],[]
    for r in range(R):
        block = [Hashes.leaf(key(r,1,j)) for j in range(L)]
        for node in block:
            raw_stream.append(node)
        old.append(block)
        old_roots.append(rfc(block,sparse.join))
    padding, tail = [],Stream(sparse)
    sizes, checks, rejections, snapshots = [],0,0,[]
    scales = [1 << j for j in range(1,B.bit_length())]
    observed = {b:set() for b in scales}
    for t in range(B+1):
        if t:
            event = 0
            previous_column = t-2
            for r,line in enumerate(shift):
                old_row = shift[r-1] if r else [0]*B
                previous = (line[previous_column]-old_row[previous_column]) if t>1 else 0
                amount = (line[t-1]-old_row[t-1]-previous)%B
                event += amount
                for _ in range(amount):
                    node = Hashes.leaf(key(r,0,len(gaps[r])))
                    gaps[r].append(node)
                    gap_streams[r].append(node)
                    raw_stream.append(node)
                assert len(gaps[r]) < L
            for _ in range((-event)%B):
                node = Hashes.leaf(key(R,0,len(padding)))
                padding.append(node)
                tail.append(node)
                raw_stream.append(node)
        slots, virtual, nodes = [],[],[]
        shift_now = 0
        for r in range(R):
            shift_now += len(gaps[r])
            if t:
                assert shift_now % B == shift[r][t-1]
            slots.extend((gap_streams[r].root(),old_roots[r]))
            virtual.extend(gaps[r])
            virtual.extend([None]*(L-len(gaps[r])))
            virtual.extend(old[r])
            nodes.extend(gaps[r])
            nodes.extend(old[r])
        if padding:
            slots.append(tail.root())
            virtual.extend(padding)
            nodes.extend(padding)
        n,V = len(nodes),len(virtual)
        assert n%B == 0 and V == 2*M+len(padding) <= 2*n
        keys = [node.first for node in nodes]
        assert keys == sorted(set(keys))
        rooted = rfc(slots,sparse.join)
        independent = Hashes()
        mirror = rfc(virtual,independent.join)
        assert rooted.digest == mirror.digest and rooted.size == n
        strongest = rfc(nodes,exact.join)
        old_perfect(strongest,B,observed)
        worst = cut_compare(rooted)
        source_root = raw_stream.root()
        for wanted in (keys[0],keys[-1],keys[n//2],key(0,0,L+2),key(R//2,1,L+3),key(R+1,0,0)):
            packet = query(rooted,keys,wanted)
            assert check_query(rooted.digest,wanted,packet) == (wanted in keys)
            checks += 1
        # A genuine unexpanded root gives neither adjacency nor an extreme key.
        absent = key(R+1,0,0)
        reject(lambda:check_query(rooted.digest,absent,b"H"+rooted.digest))
        reject(lambda:check_query(rooted.digest,keys[0],query(rooted,keys,keys[0])+b"!"))
        rejections += 2
        sizes.append(n)
        snapshots.append(dict(t=t, size=n, virtual_extent=V, excess=worst[0], achieving_k=worst[1],
                              exact_root=strongest.digest.hex(), sparse_root=rooted.digest.hex(),
                              chronological_root=source_root.digest.hex()))
    profiles = []
    for b in scales:
        worst = field_incidence(B,p,shift[:p*p],b)
        value = deficit_dp(shift,b,slack)
        if b == 2:
            assert deficit_dp(shift[:5],b,slack) == slow_deficit_dp(shift[:5],b,slack)
        # Each defective contour piece can touch at most two old blocks.
        good = max(0,value-2*slack*b*b)
        lower = good*(L//b-1)
        assert lower <= len(observed[b])
        isolating = [isolating_batch(n,b,slack) for n in sizes[1:b+1]]
        profiles.append(dict(scale=b, isolating_batches_at_first_releases=isolating,
                             max_pair_collisions_per_field_period=worst,
                             exact_relaxed_phase_count=value, obligatory_old_nodes_lower=lower,
                             actual_unique_exact_RFC_old_nodes=len(observed[b])))
    assert len(set(sizes)) == len(sizes)
    return dict(B=B,slack=slack,regions=R,old_block_size=L,prime=p,periods=periods,
                native_leaves=sizes[-1],immutable_old_leaves=M,releases=len(sizes),
                exact_distinct_hashes=len(exact.nodes), sparse_distinct_hashes=len(sparse.nodes),
                sparse_requested_joins=sparse.calls, chronological_distinct_hashes=len(chrono.nodes),
                chronological_requested_joins=chrono.calls, detached_sorted_queries=checks,
                rejected_bad_or_uninformative_proofs=rejections,
                profiles=profiles, snapshots=snapshots)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--B", type=int, default=4)
    parser.add_argument("--periods", type=int, default=4)
    parser.add_argument("--slack", type=int, default=1)
    args = parser.parse_args()
    print(json.dumps(run(args.B,args.periods,args.slack),sort_keys=True))
