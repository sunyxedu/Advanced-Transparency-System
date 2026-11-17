"""Fold closed catalogs and bind all short chronological tails in one row digest."""

from dataclasses import dataclass

from coarse_rank_catalog import digest, number
from coarse_rank_streaming import StreamingTape
from coarse_rank_tape import Opening, Pin, Profile, Tape
from linear_belt import verify_inclusion
from packed_digit_runs import mask, require


class SummaryProfile(Profile):
    def __init__(self, context, width, digit_bits, group, lanes, chunk_words, table_cells=None):
        super().__init__(digest(b'ats/coarse-rank/summary-source/v1\0'+context), width, digit_bits,
                         group, lanes, chunk_words, table_cells)
        self.tail_bytes = (group*digit_bits+7)//8
        self.count_bytes = (width+8)//8

    def vector(self, fields):
        require(type(fields) is tuple and len(fields) == self.depth, 'row vector depth')
        message = bytearray(self.context+b'V')
        previous = self.limit
        for pair in fields:
            require(type(pair) is tuple and len(pair) == 2, 'row vector field')
            count, digits = pair
            require(type(count) is int and 0 < count <= previous and type(digits) is int and
                    0 <= digits < 1 << ((count%self.group)*self.layout.bits), 'row vector encoding')
            message.extend(count.to_bytes(self.count_bytes, 'little'))
            message.extend(digits.to_bytes(self.tail_bytes, 'little'))
            previous = count
        return digest(message)

    def base(self, depth, prefix, y, root):
        require((y == 0 and root is None) or (y > 0 and type(root) is bytes and len(root) == 32),
                'dense anchor root')
        return digest(self.context+b'B'+number(depth)+number(prefix)+number(y)+(b'' if root is None else root))

    def fold(self, head, depth, prefix, start, size, root):
        require(type(root) is bytes and len(root) == 32, 'sorted root')
        return digest(self.context+b'F'+head+number(depth)+number(prefix)+number(start)+number(size)+root)

    def matches(self, digits, n, wanted):
        hits = 0
        for _ in range(n):
            hits += digits & self.layout.digit_mask == wanted
            digits >>= self.layout.bits
        return hits


@dataclass(frozen=True)
class Receipt:
    kind: bytes
    fields: tuple
    root: bytes

    def encode(self):
        require(type(self.kind) is bytes and self.kind in (b'V',b'F') and type(self.root) is bytes and
                len(self.root) == 32 and type(self.fields) is tuple and len(self.fields) == 3, 'summary receipt')
        return self.kind+b''.join(map(number, self.fields))+self.root


class Local:
    def __init__(self, retain):
        self.count = self.tail = 0
        self.blocks, self.anchors = ([], []) if retain else (None, None)
        self.base, self.stack = None, []

    def append(self, p, digit):
        lane = self.count % p.group
        self.tail |= digit << (lane*p.layout.bits)
        self.count += 1
        if self.count % p.group == 0:
            if self.blocks is not None:
                self.blocks.append(self.tail)
            self.tail = 0

    def historical(self, p, count):
        require(0 < count <= self.count and self.blocks is not None, 'local historical cut')
        block, used = divmod(count, p.group)
        if not used:
            return 0
        word = self.blocks[block] if block < len(self.blocks) else self.tail
        return word & mask(used*p.layout.bits)

    def seal(self, p, depth, prefix, catalog, dense):
        z = self.count
        require(catalog is not None and catalog.fields[:2] == (depth, prefix), 'finished local catalog')
        start, size = catalog.fields[2:4]
        require(start+size == z, 'completed group endpoint')
        if z % p.period == 0:
            require(size == p.period and dense is not None and dense.fields == (depth,prefix,z),
                    'dense period endpoint')
            self.stack.clear()
            self.base = p.base(depth, prefix, z, dense.root)
            head = self.base
        else:
            require(dense is None, 'unexpected dense period')
            if self.base is None:
                self.base = p.base(depth, prefix, 0, None)
            while self.stack and self.stack[-1][0] < size:
                self.stack.pop()
            before = self.stack[-1][1] if self.stack else self.base
            head = p.fold(before, depth, prefix, start, size, catalog.root)
            self.stack.append((size, head))
        return Receipt(b'F', (depth,prefix,z), head)


class Summaries:
    def __init__(self, p, retain):
        self.p, self.retain = p, retain
        self.levels = [[] for _ in range(p.depth)]
        self.last_catalog, self.dense = [None]*p.depth, [None]*p.depth

    def accept(self, entry, emit):
        if entry.kind == b'C':
            self.last_catalog[entry.fields[0]] = entry
            return None, entry
        if entry.kind == b'D':
            self.dense[entry.fields[0]] = entry
            return None, entry
        require(entry.kind == b'P', 'row completion')
        p, fields = self.p, []
        _, slot, _ = entry.fields
        for depth, level in enumerate(self.levels):
            prefix = p.prefix(slot, depth)
            if prefix == len(level):
                level.append(Local(self.retain))
            local = level[prefix]
            local.append(p, p.prefix(slot, depth+1) % p.radix)
            fields.append((local.count, local.tail))
            cat, dense = self.last_catalog[depth], self.dense[depth]
            if local.count % p.group == 0:
                anchor = emit(local.seal(p, depth, prefix, cat, dense))
                if self.retain:
                    local.anchors.append(anchor)
            else:
                require(cat is None and dense is None, 'unexpected local closure')
            self.last_catalog[depth] = self.dense[depth] = None
        return emit(Receipt(b'V', entry.fields, p.vector(tuple(fields))))

    def at(self, slot, lengths):
        p = self.p
        return tuple((x, self.levels[d][p.prefix(slot,d)].historical(p,x))
                     for d,x in enumerate(lengths[:-1]))


@dataclass(frozen=True)
class Closed:
    anchor: Opening
    dense: object
    catalogs: tuple


@dataclass(frozen=True)
class RowVector:
    posting: Opening
    fields: tuple


@dataclass(frozen=True)
class Step:
    closed: object
    tail: object


@dataclass(frozen=True)
class Lookup:
    levels: tuple
    posting: Opening


class SummaryTape(Tape):
    def __init__(self, p, retain=True):
        super().__init__(p, retain)
        self.summaries = Summaries(p, retain)

    def emit(self, entry):
        return self.summaries.accept(entry, super().emit)

    def detach(self):
        super().detach()
        for level in self.summaries.levels:
            for local in level:
                local.stack.clear()
                local.base = None

    def vector_proof(self, pin, ordinal):
        receipt = self.posts[ordinal]
        slot = receipt[1].fields[1]
        lengths = self.positions.lengths(slot, ordinal+1)
        return RowVector(self.opening(pin, receipt), self.summaries.at(slot, lengths))

    def prove(self, pin, slot):
        p = self.p
        require(self.retain and type(slot) is int and 0 <= slot < pin.slots, 'allocated slot')
        x, steps = pin.rows, []
        for depth, level in enumerate(self.levels):
            prefix = p.prefix(slot, depth)
            digit = p.prefix(slot, depth+1) % p.radix
            node, local = level[prefix], self.summaries.levels[depth][prefix]
            r = x % p.group
            z, y = x-r, x-x%p.period
            count, closed, tail = 0, None, None
            if z:
                dense = None
                if y:
                    _, vector = node.snapshots[y//p.period-1]
                    chunk = vector.open(digit)
                    dense = (vector.tree.root, chunk)
                    count = vector.shape.count(vector.tree.root, digit, chunk)
                cats = []
                for start, size in p.covering(x):
                    _, cat = node.catalog(p.group, start, size)
                    bounds = cat.open(digit)
                    cats.append((cat.tree.root, bounds))
                    count += bounds.right-bounds.left
                closed = Closed(self.opening(pin, local.anchors[z//p.group-1]), dense, tuple(cats))
            if r:
                ordinal = self.positions.ordinal(depth, prefix, x-1)
                tail = self.vector_proof(pin, ordinal)
                count += p.matches(tail.fields[depth][1], r, digit)
            steps.append(Step(closed, tail))
            x = count
        ordinal = self.positions.ordinal(p.depth, slot, x-1)
        return Lookup(tuple(steps), self.opening(pin, self.posts[ordinal]))


class StreamingSummaryTape(StreamingTape):
    def __init__(self, p, spool):
        super().__init__(p, spool)
        self.summaries = Summaries(p, False)

    def emit(self, entry):
        return self.summaries.accept(entry, super().emit)


def authenticated(p, pin, opened, kind):
    require(type(opened) is Opening and type(opened.entry) is Receipt and opened.entry.kind == kind
            and type(opened.path) is tuple, 'summary opening')
    verify_inclusion(p.domain, opened.entry.encode(), opened.position, pin.items, pin.root, opened.path)
    return opened.entry


def closed_count(p, pin, depth, prefix, x, digit, proof):
    z, y = x-x%p.group, x-x%p.period
    if not z:
        require(proof is None, 'unexpected frontier')
        return 0
    require(type(proof) is Closed, 'missing frontier')
    receipt = authenticated(p, pin, proof.anchor, b'F')
    require(receipt.fields == (depth, prefix, z), 'frontier coordinate')
    count, root = 0, None
    if y:
        require(type(proof.dense) is tuple and len(proof.dense) == 2, 'dense snapshot')
        root, cell = proof.dense
        count = p.dense().count(root, digit, cell)
        require(count <= y, 'dense count')
    else:
        require(proof.dense is None, 'unexpected snapshot')
    head = p.base(depth, prefix, y, root)
    intervals = tuple(p.covering(x))
    require(type(proof.catalogs) is tuple and len(proof.catalogs) == len(intervals), 'frontier cover')
    for (start, size), pair in zip(intervals, proof.catalogs):
        require(type(pair) is tuple and len(pair) == 2, 'frontier member')
        root, bounds = pair
        head = p.fold(head, depth, prefix, start, size, root)
        count += p.sorted(size).frequency(root, digit, bounds)
    require(receipt.root == head, 'frontier commitment')
    return count


def check_request(p, pin, slot):
    require(type(pin) is Pin and type(slot) is int and all(type(n) is int for n in
            (pin.rows, pin.slots, pin.items)) and 0 <= slot < pin.slots <= pin.rows <= p.limit and
            pin.rows <= pin.items <= p.tape_limit and type(pin.root) is bytes and len(pin.root) == 32,
            'summary checkpoint')


def step_count(p, pin, slot, depth, x, step):
    require(type(step) is Step, 'summary step')
    prefix, digit = p.prefix(slot, depth), p.prefix(slot, depth+1) % p.radix
    count = closed_count(p, pin, depth, prefix, x, digit, step.closed)
    r = x % p.group
    if r:
        tail = step.tail
        require(type(tail) is RowVector, 'missing terminal row summary')
        receipt = authenticated(p, pin, tail.posting, b'V')
        row, seen, rank = receipt.fields
        require(row < pin.rows and seen < pin.slots and 0 < rank <= row+1 and p.prefix(seen, depth) == prefix,
                'summary row or prefix')
        require(p.vector(tail.fields) == receipt.root and tail.fields[0][0] == row+1 and
                tail.fields[depth][0] == x and tail.fields[-1][0] >= rank, 'terminal prefix occurrence')
        count += p.matches(tail.fields[depth][1], r, digit)
    else:
        require(step.tail is None, 'surplus terminal row')
    require(0 < count <= x, 'allocated digit count')
    return count


def final_row(p, pin, slot, x, posting):
    row, seen, rank = authenticated(p, pin, posting, b'V').fields
    require(row < pin.rows and seen == slot and rank == x, 'final occurrence')
    return row


def read(p, pin, slot, proof):
    check_request(p, pin, slot)
    require(type(proof) is Lookup and type(proof.levels) is tuple and len(proof.levels) == p.depth, 'summary levels')
    x = pin.rows
    for depth, step in enumerate(proof.levels):
        x = step_count(p, pin, slot, depth, x, step)
    return final_row(p, pin, slot, x, proof.posting)
