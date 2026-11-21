"""Detached openings of transposed field tables; SHA-256 is the finite commitment profile."""

from hashlib import sha256, shake_256
from struct import pack

import cbor2
import numpy as np

from .counted_history import require


class TableRootMismatch(ValueError):
    """The supplied cells do not open to this circuit's domain-separated root."""


def coordinates(q, seed, repetitions):
    require(type(seed) is bytes and len(seed) == 32 and type(repetitions) is int and repetitions > 0,
            "invalid external challenge or repeat count")
    coins = shake_256(b"grid-lines-v1"+seed).digest(2*repetitions)
    pairs = [(coins[i] & (q-1), coins[i+1] & (q-1)) for i in range(0,len(coins),2)]
    slots = set()
    for a,b in pairs:
        slots.update(a*q+y for y in range(q))
        slots.update(x*q+b for x in range(q))
    return pairs, sorted(slots)


def leaf(context, slot, data):
    return sha256(b"grid-cell-v1"+context+pack(">I",slot)+data).digest()


def fork(left, right):
    return sha256(b"grid-fork-v1"+left+right).digest()


def frontier(size, slots):
    active = {size+i for i in slots}
    while 1 not in active:
        for i in sorted(active):
            if (i ^ 1) not in active:
                yield i ^ 1
        active = {i//2 for i in active}


class Word:
    def __init__(self, circuit, values):
        self.data = circuit.materialize(values)
        self.q = circuit.grid.q
        self.context = circuit.profile()
        size = self.q**2
        self.tree = [None]*(2*size)
        cells = self.data.reshape(size,-1)
        for i,cell in enumerate(cells):
            self.tree[size+i] = leaf(self.context,i,cell.tobytes())
        for i in reversed(range(1,size)):
            self.tree[i] = fork(self.tree[2*i],self.tree[2*i+1])
        self.root = self.tree[1]

    def open(self, seed, repetitions):
        _, slots = coordinates(self.q,seed,repetitions)
        cells = self.data.reshape(self.q**2,-1)
        data = [cells[i].tobytes() for i in slots]
        siblings = [self.tree[j] for j in frontier(self.q**2,slots)]
        return cbor2.dumps([data,siblings],canonical=True)


def table_groups(c, values, batch):
    g = c.grid
    n = len(c.gates)
    total = n+len(c.aux)
    for start in range(0,total,batch):
        count = min(batch,total-start)
        parts = []
        if start < n:
            parts.append(g.words(values[start:min(n,start+count)]))
        if start+count > n:
            left,right = [],[]
            for gate in c.aux[max(start-n,0):start+count-n]:
                op,u,v = c.gates[gate]
                left.append(values[u if op == "and" else gate])
                right.append(values[v if op == "and" else gate])
            a,b = g.words(left),g.words(right)
            parts.append(g.fast_extend(g.mul[a[:g.nx],b[:g.nx]],g.nx))
        data = parts[0] if len(parts) == 1 else np.concatenate(parts,axis=2)
        yield np.ascontiguousarray(data).reshape(g.q**2,count)


class StreamingWord:
    """Seal identical coordinate leaves a few gate tables at a time; rebuild only when opening."""

    def __init__(self, circuit, vals, batch=96):
        require(type(batch) is int and batch >= 1 and len(vals) == len(circuit.gates),
                "invalid table generation batch")
        self.circuit, self.values, self.batch = circuit, tuple(vals), batch
        self.q = circuit.grid.q
        size = self.q**2
        ctx = circuit.profile()
        states = [sha256(b"grid-cell-v1"+ctx+pack(">I",i)) for i in range(size)]
        for group in table_groups(self.circuit,self.values,self.batch):
            for i,h in enumerate(states):
                h.update(group[i])
        self.tree = [None]*size+[h.digest() for h in states]
        for i in reversed(range(1,size)):
            self.tree[i] = fork(self.tree[2*i],self.tree[2*i+1])
        self.root = self.tree[1]

    def open(self, seed, repetitions):
        _, slots = coordinates(self.q,seed,repetitions)
        data = [bytearray() for _ in slots]
        for group in table_groups(self.circuit,self.values,self.batch):
            for block,chunk in zip(data,group[slots],strict=True):
                block.extend(chunk)
        siblings = [self.tree[j] for j in frontier(self.q**2,slots)]
        return cbor2.dumps([[bytes(v) for v in data],siblings],canonical=True)


def read(circuit, root, seed, repetitions, packet):
    require(type(packet) is bytes and type(root) is bytes and len(root) == 32, "invalid table opening")
    wire = cbor2.loads(packet)
    require(cbor2.dumps(wire,canonical=True) == packet and type(wire) is list and len(wire) == 2,
            "invalid or trailing table packet")
    blocks, siblings = wire
    q = circuit.grid.q
    pairs, slots = coordinates(q,seed,repetitions)
    width = len(circuit.gates)+len(circuit.aux)
    require(type(blocks) is list and len(blocks) == len(slots) and
            all(type(v) is bytes and len(v) == width for v in blocks), "wrong opened table cells")
    positions = list(frontier(q*q,slots))
    require(type(siblings) is list and len(siblings) == len(positions) and
            all(type(h) is bytes and len(h) == 32 for h in siblings), "wrong table frontier")
    context = circuit.profile()
    opened = dict(zip(slots,blocks,strict=True))
    active = {q*q+i:leaf(context,i,data) for i,data in opened.items()}
    opaque = dict(zip(positions,siblings,strict=True))
    while 1 not in active:
        parents = {i//2 for i in active}
        active = {p:fork(active.get(2*p) or opaque[2*p],active.get(2*p+1) or opaque[2*p+1]) for p in parents}
    if active[1] != root:
        raise TableRootMismatch("incorrect table commitment")
    cells = {i:np.frombuffer(blob,dtype=np.uint8) for i,blob in opened.items()}
    for a,b in pairs:
        row = np.stack([cells[a*q+y] for y in range(q)])
        col = np.stack([cells[x*q+b] for x in range(q)])
        circuit.test_lines(a,b,row,col)
    return len(slots),len(positions)


def extract(circuit, data):
    """Full-word knowledge decoder for the finite profile."""
    g = circuit.grid
    n = len(circuit.gates)
    require(data.shape == (g.q,g.q,n+len(circuit.aux)) and data.dtype == np.uint8 and np.all(data < g.q),
            "wrong full table shape or alphabet")
    good_rows = np.ones(g.q,dtype=bool)
    good_cols = np.ones(g.q,dtype=bool)
    for i in range(data.shape[2]):
        page = data[:,:,i]
        bound = g.ny if i < n else 2*g.ny-1
        good_cols &= np.all(g.extend(page[:g.nx],g.nx) == page,axis=0)
        good_rows &= np.all(g.extend(page.T[:bound],bound) == page.T,axis=0)
    require(good_rows.sum() >= g.nx and good_cols.sum() >= (2*g.ny-1 if circuit.aux else g.ny),
            "not enough globally consistent lines to decode")
    chosen = tuple(int(x) for x in np.flatnonzero(good_cols)[:g.ny])
    basis = g.basis_at(chosen,range(g.ny))
    vals = []
    for i in range(n):
        page = data[:,:,i]
        native = np.zeros((g.nx,g.ny),dtype=np.uint8)
        for j,col in enumerate(chosen):
            native ^= g.mul[page[:g.nx,col,None],basis[None,:,j]]
        require(np.all(native <= 1),"nonbinary decoded word")
        vals.append(sum(int(v) << pos for pos,v in enumerate(native.flat)))
    inputs = [vals[i] for i,(op,_,_) in enumerate(circuit.gates) if op == "input"]
    require(circuit.values(inputs) == vals and all(vals[u] == vals[v] for u,v in circuit.equalities),
            "decoded execution violates its statement")
    return tuple(inputs)
