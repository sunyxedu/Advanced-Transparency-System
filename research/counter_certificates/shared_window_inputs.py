"""Share consistency evidence across every requested original RFC prefix."""

from collections import defaultdict

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rfc_catalog_query import consistency_path, verify_consistency
from rfc_source_batch import aligned_widths, fold, push_aligned
from vindex_history import digest, uint


def known_nodes(payloads):
    """Every full aligned subtree whose original leaf bytes are already present."""
    known = {}
    for index, value in sorted(payloads.items()):
        require(uint(index) and type(value) is bytes, "invalid certified raw leaf")
        lo, width = index, 1
        node = TreeHash.leaf(value)
        known[lo,width] = node
        while (lo ^ width,width) in known:
            other = known[lo ^ width,width]
            node = TreeHash.join(other,node) if lo & width else TreeHash.join(node,other)
            lo &= ~width
            width *= 2
            known[lo,width] = node
    return known


def targets(pins, certified):
    require(certified and all(uint(i) and digest(d) for i,d in (*pins.items(), *certified.items()))
            and all(i <= max(certified) for i in pins), "invalid original raw pins")
    require(all(certified[i] == pins[i] for i in pins.keys() & certified.keys())
            and (0 not in pins or pins[0] == TreeHash.empty), "different certified original raw root")
    return sorted(pins.keys() - certified.keys() - {0})


def intervals(wanted, certified, mode):
    if not wanted:
        return []
    if mode == 1:
        return [(0, min(n for n in certified if n >= wanted[-1]), wanted)]
    buckets = defaultdict(list)
    for p in wanted:
        buckets[min(n for n in certified if n >= p)].append(p)
    return [(max((s for s in certified if s<n),default=0) if mode == 2 else 0,n,values)
            for n,values in sorted(buckets.items())]


def frontier(pins, certified, provided, mode, fill):
    wanted = targets(pins,certified)
    known = known_nodes(provided)
    known.update({(0,i):d for i,d in {**pins,**certified}.items() if i and i.bit_count() == 1})
    for a,n,values in intervals(wanted,certified,mode):
        stack = []
        lo = 0
        for t in ([a] if a else []) + values + [n]:
            for width in aligned_widths(lo,t):
                node = known.get((lo,width))
                if node is None:
                    node = fill(lo,width)
                push_aligned(stack,width,node)
                lo += width
            expected = certified[t] if t in certified else pins[t]
            require(fold([v for _,v in stack]) == expected, "unrelated historical raw tree")


def produce(tree, pins, certified, values):
    from external_prefix_caps import encode
    wanted = targets(pins,certified)
    if not wanted:
        return []
    individual = []
    for p in wanted:
        choices = [[n, b"".join(consistency_path(tree.at(n),p))] for n in certified if n >= p]
        individual.append(min(choices,key=lambda x: len(encode(x))))
    options = [[0,individual]]
    root = tree.at(max(certified))
    for mode in (1,2,3):
        pieces = bytearray()
        def send(start,width):
            d = root.subroot(start,width)
            pieces.extend(d)
            return d
        frontier(pins,certified,values,mode,send)
        options.append([mode,bytes(pieces)])
    return min(options,key=lambda x: len(encode(x)))


def verify(pins, certified, values, proof):
    wanted = targets(pins,certified)
    if not wanted:
        require(proof == [], "extra original raw evidence")
        return
    require(type(proof) is list and len(proof) == 2 and type(proof[0]) is int, "invalid shared original proof")
    mode,data = proof
    if mode == 0:
        require(type(data) is list and len(data) == len(wanted), "missing raw prefix link")
        for p,v in zip(wanted,data,strict=True):
            require(type(v) is list and len(v)==2 and uint(v[0]) and v[0] in certified and p <= v[0]
                    and type(v[1]) is bytes and len(v[1])%32==0, "invalid certified raw attachment")
            verify_consistency(p,v[0],pins[p],certified[v[0]],tuple(v[1][j:j+32] for j in range(0,len(v[1]),32)))
        return
    require(mode in (1,2,3) and type(data) is bytes and len(data)%32 == 0, "unknown native prefix proof")
    at = 0
    def read(_start,_width):
        nonlocal at
        require(at+32 <= len(data),"short native prefix material")
        at += 32
        return data[at-32:at]
    frontier(pins,certified,values,mode,read)
    require(at == len(data), "trailing native prefix material")
