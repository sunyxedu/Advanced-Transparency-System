"""A bounded FIFO represented by immutable key-sorted runs with a checked rollover."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash, visit
from hash_replay_batch import digest
from packed_digit_runs import require
from rank_page_cover import Directory


@dataclass(frozen=True, slots=True)
class Row:
    key: int
    position: int
    value: bytes

    @property
    def order(self):
        return self.key,self.position

    def encode(self):
        require(type(self.key) is int and 0 <= self.key < 1 << 256 and
                type(self.position) is int and 0 <= self.position < 1 << 64 and digest(self.value),
                "invalid packet row")
        return self.key.to_bytes(32,"big") + pack(">Q",self.position) + self.value

    def leaf(self):
        return sha256(b"PSROW001" + self.encode()).digest()


NIL = sha256(b"PSSTACK0").digest()


def push(start, size, root):
    return sha256(b"PSSTACK1" + start + pack(">Q",size) + root).digest()


@dataclass(frozen=True, slots=True)
class Queue:
    size: int
    stack: bytes

    def encode(self):
        return pack(">Q",self.size) + self.stack

    def check(self, limit):
        require(type(self.size) is int and 0 <= self.size < limit and digest(self.stack)
                and (self.size or self.stack == NIL), "invalid pending queue")


EMPTY = Queue(0,NIL)


@dataclass(frozen=True, slots=True)
class Geometry:
    bases: tuple
    limit: int

    @classmethod
    def make(cls, bases):
        bases = tuple(bases)
        limit = 1
        for base in bases:
            require(type(base) is int and base >= 2, "invalid run radix")
            limit *= base
        require(bases and limit < 1 << 64, "invalid packet capacity")
        return cls(bases,limit)

    def pieces(self, size):
        parts, width = [],1
        for base in self.bases:
            size,digit = divmod(size,base)
            parts.extend([width]*digit)
            width *= base
            if not size:
                break
        return tuple(reversed(parts))

    def carry(self, size):
        parts, width = [],1
        for base in self.bases:
            size,digit = divmod(size,base)
            if digit != base-1:
                break
            parts.extend([width]*digit)
            width *= base
        return tuple(reversed(parts)),width


def index(rows):
    tree = Directory(TreeHash,True)
    for row in rows:
        tree.append_leaf(row.leaf())
    return tree


@dataclass(frozen=True, slots=True)
class Carry:
    rest: bytes
    consumed: tuple
    order: tuple


def sorted_rows(rows, order):
    require(type(order) is tuple and len(order) == len(rows), "wrong run permutation length")
    out = []
    for i in order:
        require(type(i) is int and 0 <= i < len(rows),"invalid run position")
        row = rows[i]
        require(not out or out[-1].order < row.order, "duplicate or out-of-order row")
        out.append(row)
    return tuple(out)


def append(geometry, state, row, witness):
    state.check(geometry.limit)
    require(type(row) is Row,"invalid run append")
    leaf = row.leaf()
    widths, width = geometry.carry(state.size)
    if not widths:
        require(witness is None, "unexpected carry")
        return Queue(state.size+1,push(state.stack,1,leaf)), None
    require(type(witness) is Carry and digest(witness.rest) and type(witness.consumed) is tuple and
            len(witness.consumed) == len(widths), "missing run suffix")
    full_old = witness.rest
    rows = []
    for expected, group in zip(widths,witness.consumed,strict=True):
        require(type(group) is tuple and len(group) == expected,"wrong consumed run size")
        full_old = push(full_old,expected,index(group).root())
        rows.extend(group)
    require(full_old == state.stack, "wrong old run stack")
    rows.append(row)
    ordered = sorted_rows(rows,witness.order)
    if state.size+1 == geometry.limit:
        require(width == geometry.limit and witness.rest == NIL,"partial full-packet dispatch")
        return EMPTY, ordered
    return Queue(state.size+1,push(witness.rest,width,index(ordered).root())), None


@dataclass(frozen=True, slots=True)
class Window:
    rank: int
    before: Row | None
    hits: tuple
    after: Row | None
    siblings: tuple


def result(before, hits, lower, latest):
    if latest:
        return (before,) if before is not None and before.order >= lower else ()
    return hits


def verify_window(size, key, low, high, latest, proof):
    """Return the authenticated root and answer; roots are subsequently bound by the queue stack."""
    require(type(size) is int and size > 0 and type(proof) is Window and type(proof.rank) is int and type(proof.hits) is tuple and
            type(proof.siblings) is tuple and type(latest) is bool and 0 <= low <= high,
            "invalid pending window")
    rank, end = proof.rank, proof.rank+len(proof.hits)
    require(0 <= rank <= end <= size and (proof.before is not None) == (rank>0)
            and (proof.after is not None) == (end<size) and (not latest or not proof.hits),
            "missing pending boundary")
    lower, upper = (key,low),(key,high)
    exposed = (() if proof.before is None else (proof.before,)) + proof.hits + (
              () if proof.after is None else (proof.after,))
    require(all(type(v) is Row for v in exposed) and all(x.order < y.order for x,y in zip(exposed,exposed[1:]))
            and (proof.before is None or proof.before.order < (upper if latest else lower))
            and (proof.after is None or upper <= proof.after.order)
            and all(lower <= v.order < upper for v in proof.hits), "incorrect pending boundaries")
    start = rank-int(proof.before is not None)
    cursor = iter(proof.siblings)
    def outside(i,n):
        value = next(cursor,None)
        require(digest(value),"missing pending sibling")
        return value
    root = visit(size,[(start,start+len(exposed))],outside,
                 lambda i: exposed[i-start].leaf(),TreeHash.join)
    stop = object()
    require(next(cursor,stop) is stop, "extra pending siblings")
    return root,result(proof.before,proof.hits,lower,latest)


def verify_query(geometry, state, key, low, high, latest, windows):
    state.check(geometry.limit)
    return verify_parts(geometry.pieces(state.size),state.stack,key,low,high,latest,windows)


def verify_parts(widths, stack_root, key, low, high, latest, windows):
    require(type(windows) is tuple and len(windows) == len(widths),"missing pending runs")
    stack, found = NIL, []
    for width,window in zip(widths,windows,strict=True):
        root, rows = verify_window(width,key,low,high,latest,window)
        stack = push(stack,width,root)
        found.extend(rows)
    require(stack == stack_root, "unbound queue lookup")
    require(all(x.position < y.position for x,y in zip(found,found[1:])),"overlapping packet times")
    return tuple(found[-1:] if latest else found)


class Run:
    def __init__(self, rows):
        self.rows = rows
        self.tree = index(rows)

    def open(self, key, low, high, latest):
        rows = self.rows
        right = bisect_left(rows,(key,high),key=lambda v:v.order)
        left = right if latest else bisect_left(rows,(key,low),hi=right,key=lambda v:v.order)
        start,stop = max(0,left-1),min(len(rows),right+1)
        before = rows[left-1] if left else None
        after = rows[right] if right<len(rows) else None
        hidden = []
        cut = self.tree.at(len(rows))
        visit(len(rows),[(start,stop)],lambda i,n:hidden.append(cut.subroot(i,n)),
              lambda i:None,lambda a,b:None)
        return Window(left,before,tuple(rows[left:right]),after,tuple(hidden))


class Archive:
    def __init__(self, geometry):
        self.geometry = geometry
        self.state = EMPTY
        self.runs, self.roots = [],[NIL]

    def add(self, row):
        widths, width = self.geometry.carry(self.state.size)
        taken = len(widths)
        witness = None
        rows = (row,)
        if taken:
            older = tuple(run.rows for run in self.runs[-taken:])
            flat = [v for group in older for v in group] + [row]
            order = tuple(sorted(range(len(flat)),key=lambda i:flat[i].order))
            witness = Carry(self.roots[-taken-1],older,order)
            rows = sorted_rows(flat,order)
            del self.runs[-taken:]
            del self.roots[-taken:]
        if self.state.size+1 == self.geometry.limit:
            require(not self.runs and self.roots == [NIL],"native partial dispatch")
            self.state = EMPTY
            return witness,rows
        run = Run(rows)
        self.runs.append(run)
        self.roots.append(push(self.roots[-1],width,run.tree.root()))
        self.state = Queue(self.state.size+1,self.roots[-1])
        return witness,None

    def open(self,key,low,high,latest):
        return tuple(run.open(key,low,high,latest) for run in self.runs)
