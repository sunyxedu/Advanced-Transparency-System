"""Share consistency evidence across every requested original RFC prefix."""

from collections import defaultdict

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size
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
                    known[lo,width] = node
                push_aligned(stack,width,node)
                lo += width
            expected = certified[t] if t in certified else pins[t]
            require(fold([v for _,v in stack]) == expected, "unrelated historical raw tree")


def common_cells(stops):
    """Coarsest interval roots belonging to every later RFC tree they must be used in."""
    n = stops[-1]
    pos = 0
    cells = []
    for p in stops[:-1]:
        for w in aligned_widths(pos,p):
            cells.append((pos,w))
            pos += w
    def suffix(start,size):
        if start >= pos:
            cells.append((start,size))
        elif start+size > pos:
            left = split_size(size)
            suffix(start,left)
            suffix(start+left,size-left)
    if pos<n:
        suffix(0,n)
    return cells


def common(pins, certified, provided, mode, fill):
    wanted = targets(pins,certified)
    supplied = known_nodes(provided)
    supplied.update({(0,i):h for i,h in {**pins,**certified}.items() if i and i.bit_count()==1})
    read_nodes = {}
    for a,n,values in intervals(wanted,certified,mode-3):
        stops = ([a] if a else []) + values + [n]
        active = {}
        for start,w in common_cells(stops):
            address = (start,w)
            node = read_nodes.get(address,supplied.get(address))
            if node is None and w.bit_count()>1:
                pos, peaks = start, []
                for k in aligned_widths(start,start+w):
                    if (pos,k) not in supplied:
                        break
                    peaks.append(supplied[pos,k])
                    pos += k
                if pos == start+w:
                    node = fold(peaks)
            if node is None:
                node = fill(start,w)
            active[address] = read_nodes[address] = node
        def root(start,size):
            key = (start,size)
            if key not in active:
                require(size>1,"incomplete shared prefix tree")
                left=split_size(size)
                active[key] = TreeHash.join(root(start,left),root(start+left,size-left))
            return active[key]
        for t in stops:
            require(root(0,t) == (certified[t] if t in certified else pins[t]),"different shared original tree")
        read_nodes.update(active)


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
    for mode in range(1,7):
        pieces = bytearray()
        def send(start,width):
            if width.bit_count()==1:
                d = root.subroot(start,width)
            else:
                d = tree.at(start+width).subroot(start,width)
            pieces.extend(d)
            return d
        (frontier if mode<=3 else common)(pins,certified,values,mode,send)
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
    require(1 <= mode <= 6 and type(data) is bytes and len(data)%32 == 0, "unknown native prefix proof")
    at = 0
    def read(_start,_width):
        nonlocal at
        require(at+32 <= len(data),"short native prefix material")
        at += 32
        return data[at-32:at]
    (frontier if mode<=3 else common)(pins,certified,values,mode,read)
    require(at == len(data), "trailing native prefix material")
