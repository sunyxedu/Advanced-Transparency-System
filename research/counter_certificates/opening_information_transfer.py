"""Disclosed siblings and batch-respecting information transfer for native Boolean openings."""

from bisect import bisect_left
from dataclasses import dataclass
from fractions import Fraction
from math import comb


@dataclass(frozen=True, slots=True)
class Layout:
    shard_bits: int
    digits: tuple

    def __post_init__(self):
        if (type(self.shard_bits) is not int or self.shard_bits < 0 or type(self.digits) is not tuple
                or any(type(d) is not int or d <= 0 for d in self.digits)):
            raise ValueError("invalid binary shards or local digit widths")

    @property
    def bits(self):
        return self.shard_bits+sum(self.digits)

    def boundaries(self):
        depth = self.shard_bits
        yield from range(1,depth+1)
        for width in self.digits:
            depth += width
            yield depth

    def shard(self,index):
        return index >> sum(self.digits)

    def cell(self,depth,index):
        suffix = self.bits-depth
        start = (index >> suffix) << suffix
        return start,start+(1 << suffix)

    def siblings(self,query):
        """All nonqueried child cells in this ordinary Merkle/KZH opening."""
        lo,hi = 0,1 << self.bits
        if not lo <= query < hi: raise ValueError("query outside address space")
        for depth in self.boundaries():
            take,end = self.cell(depth,query)
            size = end-take
            for start in range(lo,hi,size):
                if start != take:
                    yield depth,start,start+size
            lo,hi = take,end

    def isolate(self,left,target,right):
        """Return an actual endpoint opening and an off-path cell strictly inside the gap."""
        if not 0 <= left < target < right < 1 << self.bits:
            raise ValueError("not three ordered coordinates")
        for query in (left,right):
            for depth in self.boundaries():
                start,stop = self.cell(depth,target)
                if start <= query < stop:
                    continue
                if left < start and stop <= right:
                    return query,depth,start,stop
                break
        raise AssertionError("missing gap component")


def gap_cells(layout,updates,queries):
    changes = sorted(updates)
    lookups = sorted(queries)
    if len(set(changes+lookups)) != len(changes)+len(lookups):
        raise ValueError("transfer experiment requires distinct coordinates")
    out = []
    for left,right in zip(lookups,lookups[1:]):
        j = bisect_left(changes,left)
        if j < len(changes) and changes[j] < right and (j+1 == len(changes) or changes[j+1] > right):
            target = changes[j]
            out.append((target,*layout.isolate(left,target,right)))
    return out


def expectations(shards,changes,lookups):
    """Exact expected Q-U-Q triples and U-to-Q partial-sum runs internal to a shard."""
    shards = tuple(shards)
    total = sum(shards)
    n = changes+lookups
    if (not shards or any(type(k) is not int or k < 0 for k in shards) or type(changes) is not int
            or type(lookups) is not int or min(changes,lookups) < 0 or n > total):
        raise ValueError("invalid warm populations or distinguished requests")
    if n < 2 or not changes or not lookups:
        return Fraction(),Fraction()
    den = comb(total,n)
    pairs = triples = Fraction()
    for size in shards:
        empty = Fraction(comb(total-size,n),den)
        one = Fraction(size*comb(total-size,n-1),den)
        mean = Fraction(n*size,total)
        pairs += mean-1+empty
        triples += mean-2+2*empty+one
    runs = pairs*Fraction(changes*lookups,n*(n-1))
    isolated = triples*Fraction(changes*lookups*(lookups-1),n*(n-1)*(n-2)) if n > 2 else Fraction()
    return isolated,runs


def transfer_windows(epochs,batch,queries):
    """Generate the left child and adjacent right suffix charged at each complete tree node."""
    if any(type(x) is not int or x < 1 for x in (epochs,batch,queries)) or queries > batch:
        raise ValueError("invalid epoch horizon or operation ratio")
    fanout = 2*((batch+queries-1)//queries)
    child = 1
    while child*fanout <= epochs:
        size = child*fanout
        for base in range(0,epochs-size+1,size):
            for j in range(fanout//2):
                left = base+j*child
                yield left,left+child,base+size
        child = size
