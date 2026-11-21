"""Two authenticated low-degree lines per challenge, with separate row and column commitments."""

from hashlib import sha256, shake_256
from struct import pack

import cbor2
import numpy as np

from .counted_history import require
from .packed_trace_opening import TableRootMismatch, fork, frontier, table_groups


def dual_context(circuit):
    return sha256(b"packed-dual-profile-v1"+circuit.profile()).digest()


def pairs(q,seed,s):
    require(type(seed) is bytes and len(seed) == 32 and type(s) is int and s > 0,"invalid line challenge")
    tape = shake_256(b"packed-dual-seed-v1"+seed).digest(2*s)
    return [(tape[i] & (q-1),tape[i+1] & (q-1)) for i in range(0,len(tape),2)]


def hash_line(ctx,i):
    return sha256(b"packed-line-v1"+ctx+pack(">I",i))


def line_blocks(c,group,start,which,indices):
    q = c.grid.q
    data = group.reshape(q,q,-1)
    main = min(max(len(c.gates)-start,0),data.shape[2])
    for index in indices:
        if which == 0:
            first = data[index,:c.grid.ny,:main].T
            second = data[index,:2*c.grid.ny-1,main:].T
            yield first.tobytes()+second.tobytes()
        else:
            yield data[:c.grid.nx,index,:].T.tobytes()


class DualLineWord:
    def __init__(self,circuit,values,batch=256):
        require(type(batch) is int and batch >= 1 and len(values) == len(circuit.gates),"invalid table batch")
        self.circuit,self.values,self.batch = circuit,tuple(values),batch
        self.q = circuit.grid.q
        ctx = dual_context(circuit)
        states = [hash_line(ctx,i) for i in range(2*self.q)]
        start = 0
        for group in table_groups(self.circuit,self.values,self.batch):
            for side in (0,1):
                for i,block in enumerate(line_blocks(circuit,group,start,side,range(self.q))):
                    states[side*self.q+i].update(block)
            start += group.shape[1]
        size = 2*self.q
        self.tree = [None]*size+[h.digest() for h in states]
        for i in reversed(range(1,size)):
            self.tree[i] = fork(self.tree[2*i],self.tree[2*i+1])
        self.root = self.tree[1]

    def open(self,seed,repetitions):
        points = pairs(self.q,seed,repetitions)
        rows = sorted({a for a,_ in points})
        cols = sorted({b for _,b in points})
        slots = rows+[self.q+j for j in cols]
        blocks = {i:bytearray() for i in slots}
        start = 0
        for group in table_groups(self.circuit,self.values,self.batch):
            for side,indices in enumerate((rows,cols)):
                pieces = line_blocks(self.circuit,group,start,side,indices)
                for i,piece in zip(indices,pieces,strict=True):
                    blocks[side*self.q+i].extend(piece)
            start += group.shape[1]
        siblings = [self.tree[j] for j in frontier(2*self.q,slots)]
        return cbor2.dumps([[bytes(blocks[i]) for i in slots],siblings],canonical=True)


def read(circuit,root,seed,repetitions,packet):
    require(type(packet) is bytes and type(root) is bytes and len(root) == 32,"invalid line packet")
    wire = cbor2.loads(packet)
    require(cbor2.dumps(wire,canonical=True) == packet and type(wire) is list and len(wire) == 2,
            "noncanonical or trailing line opening")
    data,proof = wire
    g = circuit.grid
    points = pairs(g.q,seed,repetitions)
    rows,cols = sorted({a for a,_ in points}),sorted({b for _,b in points})
    slots = rows+[g.q+b for b in cols]
    size = 2*g.q
    positions = list(frontier(size,slots))
    require(type(data) is list and len(slots) == len(data) and type(proof) is list and
            len(proof) == len(positions) and all(type(h) is bytes and len(h) == 32 for h in proof),
            "wrong number of dual lines or frontier nodes")
    n,k = len(circuit.gates),len(circuit.aux)
    ctx = dual_context(circuit)
    active = {}
    for i,blob in zip(slots,data,strict=True):
        expected = (g.ny*n+(2*g.ny-1)*k) if i < g.q else g.nx*(n+k)
        require(type(blob) is bytes and len(blob) == expected,"wrong encoded line length")
        h = hash_line(ctx,i)
        h.update(blob)
        active[size+i] = h.digest()
    opaque = dict(zip(positions,proof,strict=True))
    while 1 not in active:
        parents = {i//2 for i in active}
        active = {p:fork(active.get(2*p) or opaque[2*p],active.get(2*p+1) or opaque[2*p+1]) for p in parents}
    if active[1] != root:
        raise TableRootMismatch("wrong two-line commitment")
    lines = {}
    for i,blob in zip(slots,data,strict=True):
        samples = np.frombuffer(blob,dtype=np.uint8)
        require(np.all(samples < g.q),"invalid dual field alphabet")
        if i >= g.q:
            lines[i] = samples.reshape(n+k,g.nx).T
        else:
            first = samples[:n*g.ny].reshape(n,g.ny).T
            second = samples[n*g.ny:].reshape(k,2*g.ny-1).T
            lines[i] = first,second,np.concatenate((first,second[:g.ny]),axis=1)
    def at(samples,d,point):
        return np.bitwise_xor.reduce(g.mul[g.bases[d][point,:,None],samples],axis=0)
    if repetitions > g.width.bit_length():
        circuit.prepare_constants()
    for a,b in points:
        first,second,original = lines[a]
        col = lines[g.q+b]
        row_cross = np.concatenate((at(first,g.ny,b),at(second,2*g.ny-1,b)))
        circuit.test_values(a,b,original,col,row_cross,at(col,g.nx,a))
    return len(slots),len(positions)


def extract(circuit, rows, cols):
    """Recover the native words from split line oracles above the agreement threshold."""
    g = circuit.grid
    n = len(circuit.gates)
    require(rows.shape == cols.shape == (g.q,g.q,n+len(circuit.aux)) and np.all(rows < g.q)
            and np.all(cols < g.q),"invalid split oracle dimensions or cells")
    for a in range(g.q):
        g.line(rows[a,:,:n],g.ny)
        g.line(rows[a,:,n:],2*g.ny-1)
        g.line(cols[:,a],g.nx)
    agreements = np.all(rows == cols,axis=2)
    major = np.flatnonzero(2*agreements.sum(axis=0) > g.q)
    require(len(major) >= g.ny,"too few mutually agreeing columns")
    chosen = tuple(int(x) for x in major[:g.ny])
    basis = g.basis_at(chosen,range(g.ny))
    native = np.zeros((g.nx,g.ny,n),dtype=np.uint8)
    for j,col in enumerate(chosen):
        native ^= g.mul[cols[:g.nx,col,None,:n],basis[None,:,j,None]]
    require(np.all(native <= 1),"nonbinary split-oracle witness")
    vals = [sum(int(v) << j for j,v in enumerate(native[:,:,i].flat)) for i in range(n)]
    inputs = [vals[i] for i,row in enumerate(circuit.gates) if row[0] == "input"]
    require(circuit.values(inputs) == vals and all(vals[i] == vals[j] for i,j in circuit.equalities),
            "incorrect recovered word execution")
    return tuple(inputs)
