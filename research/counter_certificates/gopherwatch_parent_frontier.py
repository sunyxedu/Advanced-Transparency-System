"""Conditional native side words on the actually captured GopherWatch v0.1.0 lookup paths."""

from collections import defaultdict
from hashlib import sha256
from struct import pack

from native_parent_words import xor
from packed_digit_runs import require
from vindex_cold_public import decode_increasing


ROOT = 0, bytes(32)
EMPTY_LABEL = 0, bytes([1])*32


def h(data):
    return sha256(data).digest()


def label(bits, path):
    require(type(bits) is int and 0 <= bits <= 256 and type(path) is bytes
            and (bits+7)//8 <= len(path) <= 32, 'invalid legacy prefix label')
    padded = path.ljust(32,b'\0')
    if (bits,padded) == EMPTY_LABEL:
        return EMPTY_LABEL
    value = int.from_bytes(padded,'big')
    require(not (value & ((1 << (256-bits))-1)), 'noncanonical legacy prefix label')
    return bits,padded


def wrapper(tag, digest):
    n,p = tag
    return h(digest+h(pack('>I',n)+p))


def has(tag, prefix):
    n,p = tag
    m,r = prefix
    return prefix != EMPTY_LABEL and n >= m and (int.from_bytes(p,'big') ^ int.from_bytes(r,'big')) >> (256-m) == 0


def graft(la, lb):
    require(la != lb and not (la != EMPTY_LABEL and lb != EMPTY_LABEL and (has(la,lb) or has(lb,la))),
            'invalid legacy fork')
    dist = int.from_bytes(la[1],'big') ^ int.from_bytes(lb[1],'big')
    n = min(la[0],lb[0],256-dist.bit_length())
    space = 256-n
    val = int.from_bytes(la[1],'big')
    parent = (n, ((val >> space) << space).to_bytes(32,'big'))
    first = lb if la == EMPTY_LABEL else la
    side = (int.from_bytes(first[1],'big') >> (255-n)) & 1
    return parent, ((la,lb) if (side == 0) == (first == la) else (lb,la))


def merger(a,b):
    parent, children = graft(a[0],b[0])
    left,right = (a,b) if children[0] == a[0] else (b,a)
    return (parent,wrapper(parent,h(left[1]+right[1]))),children


def primitive(key, tape):
    route = (256, h(key.encode()))
    positions = decode_increasing(tape)
    require(all(a < b for a,b in zip(positions,positions[1:])), 'invalid deployed posting order')
    if not positions:
        return route,None
    return route,wrapper(route, h(b''.join(pack('>Q',i) for i in positions)))


class Scope:
    def __init__(self, key_rows, root):
        self.root = root
        self.values, self.children, self.primitive, self.paths = {}, {}, {}, {}
        self.demands, self.absolute = set(),set()
        def record(pair):
            k,v = pair
            require(len(v) == 32 and self.values.setdefault(k,v) == v, 'conflicting captured native values')
            return pair
        def combine(a,b):
            p,children = merger(a,b)
            require(self.children.setdefault(p[0],children) == children, 'conflicting observed native branches')
            return record(p)
        for key,(postings,rows) in key_rows:
            route,start = primitive(key,postings)
            siblings = [record((label(n,p),d)) for n,p,d in rows]
            self.paths[key] = [x[0] for x in siblings]
            if start is not None:
                self.primitive[key] = start
                current = record((route,start))
            else:
                require(len(siblings) >= 2 and all(not has(route,k) for k,_ in siblings[:2]),
                        'missing independent negative guards')
                self.absolute.update(d for _,d in siblings[:2])
                current = combine(*siblings[:2])
                require(has(route,current[0]), 'wrong signed absence region')
                siblings = siblings[2:]
            for other in siblings:
                self.demands.add((current[1],other[1]))
                current = combine(current,other)
            require(current == (ROOT,root), 'reconstructed path misses genuine map root')

    def frontier(self):
        primitive = set(self.primitive.values())
        return {v for k,v in self.values.items() if k not in self.children and v not in primitive}


def components(vertices, edges):
    """Small captured-path directed graph. Reachability also supplies an independent finite SCC check."""
    out = defaultdict(set)
    for a,b in edges:
        out[a].add(b)
    reachable = {}
    for v in vertices:
        seen, todo = {v}, [v]
        while todo:
            for u in out[todo.pop()]-seen:
                seen.add(u)
                todo.append(u)
        reachable[v] = seen
    return {v:min(u for u in reachable[v] if v in reachable[u]) for v in vertices}


class Choice:
    def __init__(self, scopes):
        required = set().union(*(s.absolute for s in scopes))
        edges = set().union(*(s.demands for s in scopes))
        heads = {s.root for s in scopes}
        primitives = set().union(*(s.primitive.values() for s in scopes))
        self.free = heads | primitives
        self.wanted = (required | {v for _,v in edges})-self.free
        vertices = required | {v for e in edges for v in e} | self.free
        groups = components(vertices,edges)
        anchored = {groups[v] for v in required | self.free | (vertices-self.wanted)}
        anchored.update(groups[b] for a,b in edges if groups[a] != groups[b])
        self.relative = {v:groups[v] for v in self.wanted if groups[v] not in anchored}
        self.paid = {v:(xor(v,self.relative[v]) if v in self.relative else v)
                     for v in self.wanted if self.relative.get(v) != v}
        self.seeds = len(set(self.relative.values()))
        require(len(self.paid) == len(self.wanted)-self.seeds, 'incorrect restricted native custody')
        for known,wanted in edges:
            word,masked = self.side(known,wanted)
            require((xor(known,word) if masked else word) == wanted, 'unrecovered authentic legacy sibling')

    def side(self, known, requested):
        if requested in self.relative:
            rep = self.relative[requested]
            require(self.relative.get(known) == rep, 'unavailable local native side information')
            return xor(self.paid.get(known,bytes(32)),self.paid.get(requested,bytes(32))),True
        return self.paid[requested] if requested in self.paid else requested, False


def one_join(scopes, choice):
    """Enumerate the few requested hashes whose plaintext native children are present in this capture."""
    trees = {}
    guards_and_sides = []
    for s in scopes:
        for p,(a,b) in s.children.items():
            data = ((a,s.values[a]),(b,s.values[b]))
            require(trees.setdefault(s.values[p],data) == data, 'ambiguous captured preimage')
        guards_and_sides.extend({s.values[v] for v in path} for path in s.paths.values())
    basis = choice.wanted - trees.keys()
    variable = sorted(choice.wanted-basis)
    require(len(variable) <= 20, 'capture exceeds the finite literal enumeration')
    best = choice.wanted
    for mask in range(1,1 << len(variable)):
        omitted = {v for i,v in enumerate(variable) if mask >> i & 1}
        if any(len(omitted & path) > 1 for path in guards_and_sides):
            continue
        extra = {h for v in omitted for _,h in trees[v]}
        if omitted & extra:
            continue
        kept = (choice.wanted-omitted) | (extra-choice.free)
        if len(kept) < len(best):
            best = kept
    return dict(opaque=basis, variable=len(variable), explored=1 << len(variable), literal=best, preimages=trees)
