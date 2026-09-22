"""Canonical shape checks for a smaller branch encoding, not a deployed log.

The earlier sized hash format remains untouched. Checkpoint wrappers bind the
context, source length and topology; only child digests enter branch hashes.
"""
from dataclasses import dataclass
import hashlib
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('canonical_buffered', HERE.parent/'buffered_bagging/model.py')
topology = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = topology
spec.loader.exec_module(topology)
KINDS = ('flat','nested','nested8','buffered')
CAPACITY = (2**64-1)//8-1
DOMAIN = b'ATS-SIZED-PERSISTENT-BELT-V0\0'


def leaf(context, record):
    assert len(context) == 32
    return hashlib.sha384(DOMAIN+context+b'\0'+len(record).to_bytes(8,'big')+record).digest()


def branch(children):
    assert len(children) in (2,3) and all(len(x) == 48 for x in children)
    return hashlib.sha384(bytes([1 if len(children) == 2 else 3])+b''.join(children)).digest()


def wrap(context, levels, kind, n, inner):
    assert len(context) == 32 and 0 <= levels <= 20 and kind in KINDS
    assert 0 <= n <= CAPACITY and len(inner) == 48
    data = b'\4ATS1'+context+bytes([levels,KINDS.index(kind)])+n.to_bytes(8,'big')+inner
    assert len(data) == 95
    return hashlib.sha384(data).digest()


def empty(context, levels, kind):
    inner = hashlib.sha384(DOMAIN+context+b'\2').digest()
    return wrap(context,levels,kind,0,inner)


def root(n, levels, kind):
    assert 1 <= n <= CAPACITY and 0 <= levels <= 20 and kind in KINDS
    return topology.root(n,topology.Profile(levels),'flat' if kind == 'flat' else 'nested',
                         8 if kind == 'nested8' else 0,kind == 'buffered')


@dataclass(frozen=True)
class Checkpoint:
    size: int
    digest: bytes


def path(tree, index):
    assert tree.start <= index < tree.start+tree.size
    steps = []
    while tree.size > 1:
        children = tree.children()
        slot = next(i for i,x in enumerate(children) if x.start <= index < x.start+x.size)
        steps.append((slot,tuple(x for i,x in enumerate(children) if i != slot)))
        tree = children[slot]
    return tuple(reversed(steps))


class Prover:
    def __init__(self, context, levels, kind, records):
        self.context,self.levels,self.kind,self.records = context,levels,kind,tuple(records)
        self.cache = {}

    def digest(self, tree):
        if tree not in self.cache:
            self.cache[tree] = leaf(self.context,self.records[tree.start]) if tree.size == 1 else branch(tuple(self.digest(x) for x in tree.children()))
        return self.cache[tree]

    def checkpoint(self, n):
        assert 0 <= n <= len(self.records)
        value = empty(self.context,self.levels,self.kind) if n == 0 else wrap(self.context,self.levels,self.kind,n,self.digest(root(n,self.levels,self.kind)))
        return Checkpoint(n,value)

    def inclusion(self, n, index):
        return tuple(self.digest(node) for _,siblings in path(root(n,self.levels,self.kind),index) for node in siblings)

    def consistency(self, m, n):
        assert 0 <= m <= n <= len(self.records)
        if m == 0 or m == n:
            return ()
        cut,_,_ = topology.base.common_cut(root(m,self.levels,self.kind),root(n,self.levels,self.kind))
        return tuple(self.digest(node) for node in cut)


class Verifier:
    """Only public parameters, endpoints, one queried record and proof digests."""
    def __init__(self, context, levels, kind):
        assert len(context) == 32 and 0 <= levels <= 20 and kind in KINDS
        self.context,self.levels,self.kind = context,levels,kind

    def checkpoint(self, cp):
        assert 0 <= cp.size <= CAPACITY and len(cp.digest) == 48
        if cp.size == 0:
            assert cp.digest == empty(self.context,self.levels,self.kind)

    def inclusion(self, cp, index, record, proof):
        self.checkpoint(cp)
        steps = path(root(cp.size,self.levels,self.kind),index)
        assert len(proof) == sum(len(x) for _,x in steps)
        current,at = leaf(self.context,record),0
        for slot,siblings in steps:
            children = list(proof[at:at+len(siblings)])
            children.insert(slot,current)
            current = branch(children)
            at += len(siblings)
        assert wrap(self.context,self.levels,self.kind,cp.size,current) == cp.digest

    def consistency(self, old, new, proof):
        self.checkpoint(old)
        self.checkpoint(new)
        assert old.size <= new.size
        if old.size == 0 or old.size == new.size:
            assert not proof and (old.size == 0 or old == new)
            return
        a,b = root(old.size,self.levels,self.kind),root(new.size,self.levels,self.kind)
        cut,prefix,_ = topology.base.common_cut(a,b)
        assert len(proof) == len(cut)
        def close(tree, pieces, digests):
            at = 0
            def visit(node):
                nonlocal at
                if at < len(pieces) and node == pieces[at]:
                    value = digests[at]
                    assert len(value) == 48
                    at += 1
                    return value
                return branch(tuple(visit(x) for x in node.children()))
            value = visit(tree)
            assert at == len(pieces)
            return value
        assert wrap(self.context,self.levels,self.kind,old.size,close(a,cut[:prefix],proof[:prefix])) == old.digest
        assert wrap(self.context,self.levels,self.kind,new.size,close(b,cut,proof)) == new.digest


def unsafe_unsized_path(context, raw_root, size, index, record, steps):
    """Deliberately incorrect comparator: trusts sizes that its hashes omit."""
    current,count,position = leaf(context,record),1,0
    for slot,siblings in steps:
        children = list(siblings)
        children.insert(slot,(count,current))
        position += sum(s for s,_ in children[:slot])
        count = sum(s for s,_ in children)
        current = branch(tuple(digest for _,digest in children))
    return (current,count,position) == (raw_root,size,index)
