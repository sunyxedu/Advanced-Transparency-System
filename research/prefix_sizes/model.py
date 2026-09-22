"""Generic sized proofs with the final child size derived from the total.

The node commitment is the pair (total size, digest). A checkpoint wrapper
authenticates that pair. This model is not a deployment or novelty claim.
"""
from dataclasses import dataclass
import hashlib
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('prefix_wide_topology',HERE.parent/'radix_four/model.py')
topology = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = topology
spec.loader.exec_module(topology)
CAPACITY = (2**64-1)//8-1
DOMAIN = b'ATS-SIZED-PERSISTENT-BELT-V0\0'


@dataclass(frozen=True)
class Summary:
    size: int
    digest: bytes


def leaf(context,record):
    assert len(context) == 32
    return Summary(1,hashlib.sha384(DOMAIN+context+b'\0'+len(record).to_bytes(8,'big')+record).digest())


def join(children):
    arity = len(children)
    assert 2 <= arity <= 16
    assert all(0 < x.size <= CAPACITY and len(x.digest) == 48 for x in children)
    total = sum(x.size for x in children)
    assert total <= CAPACITY
    data = bytes([0x10+arity])+b''.join(x.size.to_bytes(8,'big') for x in children[:-1])
    data += b''.join(x.digest for x in children)
    return Summary(total,hashlib.sha384(data).digest())


def wrap(context,radix,levels,kind,node):
    assert len(context) == 32 and 2 <= radix <= 16 and 0 <= levels <= 20 and kind in topology.KINDS
    assert 0 <= node.size <= CAPACITY and len(node.digest) == 48
    data = b'\4ATS2'+context+bytes([radix,levels,topology.KINDS.index(kind)])+node.size.to_bytes(8,'big')+node.digest
    assert len(data) == 96
    return Summary(node.size,hashlib.sha384(data).digest())


def empty(context):
    return Summary(0,hashlib.sha384(DOMAIN+context+b'\2').digest())


@dataclass(frozen=True)
class Inclusion:
    steps: tuple

    def logical_bytes(self):
        return 8+sum(1+56*len(siblings) for _,siblings in self.steps)


@dataclass(frozen=True)
class Consistency:
    cut: tuple = ()
    old: tuple = ()
    new: tuple = ()

    def logical_bytes(self):
        return 24+56*len(self.cut)+len(self.old)+len(self.new)


class Prover:
    def __init__(self,context,radix,levels,kind,records):
        self.context,self.profile,self.kind = context,topology.Profile(radix,levels),kind
        self.records,self.cache = tuple(records),{}

    def root(self,n):
        return topology.root(n,self.profile,self.kind)

    def summary(self,node):
        if node not in self.cache:
            self.cache[node] = leaf(self.context,self.records[node.start]) if node.size == 1 else join(tuple(self.summary(x) for x in node.children()))
        return self.cache[node]

    def checkpoint(self,n):
        assert 0 <= n <= len(self.records)
        raw = empty(self.context) if n == 0 else self.summary(self.root(n))
        return wrap(self.context,self.profile.low_radix,self.profile.low_levels,self.kind,raw)

    def inclusion(self,n,index):
        assert 0 <= index < n <= len(self.records)
        node,steps = self.root(n),[]
        while node.size > 1:
            children = node.children()
            slot = next(i for i,x in enumerate(children) if x.start <= index < x.start+x.size)
            steps.append((slot,tuple(self.summary(x) for i,x in enumerate(children) if i != slot)))
            node = children[slot]
        return Inclusion(tuple(reversed(steps)))

    def consistency(self,m,n):
        assert 0 <= m <= n <= len(self.records)
        if m == 0 or m == n:
            return Consistency()
        a,b = self.root(m),self.root(n)
        cut,prefix,_ = topology.common_cut(a,b)
        def program(tree,pieces):
            out,at = [],0
            def visit(node):
                nonlocal at
                if at < len(pieces) and node == pieces[at]:
                    at += 1
                    out.append(0)
                else:
                    children = node.children()
                    for child in children:
                        visit(child)
                    out.append(len(children))
            visit(tree)
            assert at == len(pieces)
            return tuple(out)
        return Consistency(tuple(self.summary(x) for x in cut),program(a,cut[:prefix]),program(b,cut))


class Verifier:
    """Generic proof verification; no endpoint-tree reconstruction or records."""
    def __init__(self,context,radix,levels,kind):
        assert len(context) == 32 and 2 <= radix <= 16 and 0 <= levels <= 20 and kind in topology.KINDS
        self.context,self.radix,self.levels,self.kind = context,radix,levels,kind

    def wrap(self,node):
        return wrap(self.context,self.radix,self.levels,self.kind,node)

    def checkpoint(self,cp):
        assert 0 <= cp.size <= CAPACITY and len(cp.digest) == 48
        if cp.size == 0:
            assert cp == self.wrap(empty(self.context))

    def inclusion(self,cp,index,record,proof):
        self.checkpoint(cp)
        assert 0 <= index < cp.size
        current,position = leaf(self.context,record),0
        for slot,siblings in proof.steps:
            assert 0 <= slot <= len(siblings) and len(siblings)+1 in (2,self.radix)
            children = list(siblings)
            children.insert(slot,current)
            position += sum(x.size for x in children[:slot])
            current = join(children)
            assert current.size <= cp.size
        assert current.size == cp.size and position == index and self.wrap(current) == cp

    def close(self,cut,program):
        assert cut and len(program) <= 2*len(cut)-1
        stack,at = [],0
        for op in program:
            if op == 0:
                assert at < len(cut) and 0 < cut[at].size <= CAPACITY and len(cut[at].digest) == 48
                stack.append(cut[at])
                at += 1
            else:
                assert op in (2,self.radix) and len(stack) >= op
                value = join(stack[-op:])
                del stack[-op:]
                stack.append(value)
        assert at == len(cut) and len(stack) == 1
        return stack[0]

    def consistency(self,old,new,proof):
        self.checkpoint(old)
        self.checkpoint(new)
        assert old.size <= new.size
        if old.size == 0 or old.size == new.size:
            assert not proof.cut and not proof.old and not proof.new
            assert old.size == 0 or old == new
            return
        total,boundary = 0,None
        for i,node in enumerate(proof.cut):
            assert node.size > 0 and len(node.digest) == 48
            total += node.size
            assert total <= new.size
            if total == old.size:
                boundary = i+1
        assert total == new.size and boundary is not None
        assert self.wrap(self.close(proof.cut[:boundary],proof.old)) == old
        assert self.wrap(self.close(proof.cut,proof.new)) == new
