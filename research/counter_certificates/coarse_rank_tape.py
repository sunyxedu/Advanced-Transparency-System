"""Original-cut keyed rank from an immutable sequence of certified receipts."""

from dataclasses import dataclass, field

from coarse_rank_catalog import Catalog, Dense, DenseShape, SortedShape, digest, number
from coarse_rank_postings import PrefixPositions
from linear_belt import Domains, Manager, Store, verify_inclusion
from packed_digit_runs import Layout, TableLayout, merge, require


class Profile:
    def __init__(self, context, width, digit_bits, group, lanes, chunk_words, table_cells=None):
        require(type(context) is bytes and len(context) == 32, 'source context')
        require(1 <= digit_bits <= min(width, 16) and width <= 54, 'finite profile')
        require(group >= 1 and group & (group-1) == 0 and chunk_words >= 1, 'group geometry')
        self.layout = (Layout(digit_bits, lanes) if table_cells is None else
                       TableLayout(digit_bits, lanes, table_cells))
        self.width, self.group, self.chunk_words = width, group, chunk_words
        self.radix, self.depth = 1 << digit_bits, (width+digit_bits-1)//digit_bits
        self.period = self.radix*group
        self.limit = 1 << width
        self.tape_limit = self.limit*(3*self.depth+1)
        geometry = (width, digit_bits, group, lanes, chunk_words)
        self.context = digest(b'ats/coarse-rank/profile/v1\0'+context+b''.join(map(number, geometry)))
        self.domain = Domains(self.context.hex(), 'immutable-rank')

    def prefix(self, slot, depth):
        return slot >> ((self.depth-depth)*self.layout.bits)

    def sorted(self, size):
        return SortedShape(self.context, size, self.layout, self.chunk_words)

    def dense(self):
        return DenseShape(self.context, self.radix, self.chunk_words, (self.width+8)//8)

    def covering(self, length):
        base = length-length%self.period
        groups = (length-base)//self.group
        start = base
        while groups:
            n = 1 << (groups.bit_length()-1)
            size = n*self.group
            yield start, size
            start += size
            groups -= n


@dataclass(frozen=True)
class Pin:
    rows: int
    slots: int
    items: int
    root: bytes


@dataclass(frozen=True)
class Entry:
    kind: bytes
    fields: tuple
    root: bytes = b''

    def encode(self):
        require(type(self.kind) is bytes and self.kind in (b'P', b'C', b'D'), 'receipt type')
        arity = {b'P': 3, b'C': 5, b'D': 3}[self.kind]
        require(type(self.fields) is tuple and len(self.fields) == arity and
                type(self.root) is bytes and len(self.root) == (0 if self.kind == b'P' else 32),
                'receipt shape')
        return self.kind+b''.join(map(number, self.fields))+self.root


@dataclass(frozen=True)
class Opening:
    position: int
    entry: Entry
    path: tuple


@dataclass(frozen=True)
class LevelProof:
    dense: object
    catalogs: tuple
    last_base: object
    tail: tuple


@dataclass(frozen=True)
class Lookup:
    levels: tuple
    posting: Opening


class Counts:
    """Direct child counts for a replayer that serves no historical selects."""

    def __init__(self, profile):
        self.p = profile
        self.levels = [[] for _ in range(profile.depth)]
        self.rows = self.slots = 0

    def append(self, slot):
        for d, level in enumerate(self.levels, 1):
            child = self.p.prefix(slot, d)
            if child == len(level):
                level.append(0)
            level[child] += 1
        self.rows += 1
        self.slots = max(self.slots, slot+1)
        return self.levels[-1][slot]

    def count(self, depth, prefix):
        if depth == 0:
            return self.rows
        level = self.levels[depth-1]
        return level[prefix] if prefix < len(level) else 0


@dataclass
class Node:
    tail: list = field(default_factory=list)
    runs: list = field(default_factory=list)
    catalogs: list = field(default_factory=list)
    snapshots: list = field(default_factory=list)

    def catalog(self, base, start, size):
        return self.catalogs[(size//base).bit_length()-1][start//size]


class Tape:
    def __init__(self, profile, retain=True):
        self.p, self.retain = profile, retain
        self.store = Store(profile.domain, profile.tape_limit) if retain else None
        self.manager = self.store.manager if retain else Manager(profile.domain, False, profile.tape_limit)
        self.positions = self.make_positions(profile) if retain else Counts(profile)
        self.levels = [[] for _ in range(profile.depth)]
        self.posts = [] if retain else None
        self.writable = True

    def make_positions(self, profile):
        return PrefixPositions(profile.width, profile.layout.bits, profile.group)

    def make_catalog(self, data, children, routes):
        return Catalog(self.p.sorted(data.size), data, children, routes)

    def pin(self):
        return Pin(self.positions.rows, self.positions.slots, self.manager.count, self.manager.root)

    def emit(self, entry):
        blob = entry.encode()
        at = self.manager.count
        if self.retain:
            self.store.append(blob)
        else:
            self.manager.append_leaf(self.p.domain.leaf(blob))
        return at, entry

    def seal(self, node, depth, prefix, end, ordinal, data, children=None, routes=None):
        size = data.size
        cat = self.make_catalog(data, children, routes)
        receipt = self.emit(Entry(b'C', (depth, prefix, end-size, size, ordinal), cat.tree.root))
        if self.retain:
            height = (size//self.p.group).bit_length()-1
            if height == len(node.catalogs):
                node.catalogs.append([])
            require(len(node.catalogs[height]) == (end-size)//size, 'catalog sequence')
            node.catalogs[height].append((receipt, cat))
        return cat if self.retain else None

    def append(self, slot):
        p = self.p
        source = self.positions
        require(self.writable and type(slot) is int and 0 <= slot <= source.slots
                and source.rows < p.limit, 'row admission')
        ordinal = source.rows
        rank = source.append(slot)
        for depth, level in enumerate(self.levels):
            prefix = p.prefix(slot, depth)
            if prefix == len(level):
                level.append(Node())
            node = level[prefix]
            digit = p.prefix(slot, depth+1) % p.radix
            node.tail.append(digit)
            if len(node.tail) < p.group:
                continue
            end = source.count(depth, prefix)
            data = p.layout.sorted_run(node.tail)
            node.tail.clear()
            cat = self.seal(node, depth, prefix, end, ordinal, data)
            while node.runs and node.runs[-1][0].size == data.size:
                old, other = node.runs.pop()
                data, bits = merge(old, data)
                children = (other, cat) if self.retain else None
                cat = self.seal(node, depth, prefix, end, ordinal, data, children, bits)
            if end % p.period:
                node.runs.append((data, cat))
            else:
                require(not node.runs and data.size == p.period, 'period alignment')
                first = prefix*p.radix
                dense = Dense(p.dense(), [source.count(depth+1, first+i) for i in range(p.radix)])
                receipt = self.emit(Entry(b'D', (depth, prefix, end), dense.tree.root))
                if self.retain:
                    node.snapshots.append((receipt, dense))
        post = self.emit(Entry(b'P', (ordinal, slot, rank)))
        if self.retain:
            self.posts.append(post)

    def detach(self):
        require(self.retain and self.writable, 'archival role')
        for level in self.levels:
            for node in level:
                node.runs.clear()
                node.tail.clear()
        self.writable = False
        self.manager.peaks = self.manager.regions = self.manager.pairs = None

    def opening(self, pin, receipt):
        position, entry = receipt
        require(position < pin.items, 'receipt exceeds original cut')
        return Opening(position, entry, tuple(self.store.inclusion(position, pin.items)))

    def prove(self, pin, slot):
        p = self.p
        require(self.retain and type(slot) is int and 0 <= slot < pin.slots, 'allocated slot')
        x = pin.rows
        levels = []
        for depth, level in enumerate(self.levels):
            prefix = p.prefix(slot, depth)
            digit = p.prefix(slot, depth+1) % p.radix
            node = level[prefix]
            y, r = x-x%p.period, x%p.group
            count, dense = 0, None
            if y:
                receipt, vector = node.snapshots[y//p.period-1]
                chunk = vector.open(digit)
                count = vector.shape.count(vector.tree.root, digit, chunk)
                dense = (self.opening(pin, receipt), chunk)
            catalogs = []
            for start, size in p.covering(x):
                receipt, cat = node.catalog(p.group, start, size)
                boundaries = cat.open(digit)
                catalogs.append((self.opening(pin, receipt), boundaries))
                count += boundaries.right-boundaries.left
            z = x-r
            last = None
            if r and z:
                receipt, _ = node.catalog(p.group, z-p.group, p.group)
                last = self.opening(pin, receipt)
            tail = []
            for pos in range(z, x):
                ordinal = self.positions.ordinal(depth, prefix, pos)
                posting = self.opening(pin, self.posts[ordinal])
                tail.append(posting)
                count += p.prefix(posting.entry.fields[1], depth+1) % p.radix == digit
            levels.append(LevelProof(dense, tuple(catalogs), last, tuple(tail)))
            x = count
        ordinal = self.positions.ordinal(p.depth, slot, x-1)
        return Lookup(tuple(levels), self.opening(pin, self.posts[ordinal]))


def authenticated(p, pin, opened, kind):
    require(type(opened) is Opening and type(opened.entry) is Entry and opened.entry.kind == kind and
            type(opened.path) is tuple, 'typed tape opening')
    verify_inclusion(p.domain, opened.entry.encode(), opened.position, pin.items, pin.root, opened.path)
    return opened.entry


def manifest(p, pin, opened, expected):
    entry = authenticated(p, pin, opened, b'C')
    require(entry.fields[:-1] == expected and entry.fields[-1] < pin.rows, 'catalog coordinates')
    return entry


def read(p, pin, slot, proof):
    require(type(pin) is Pin and type(slot) is int and 0 <= slot < pin.slots <= pin.rows <= p.limit and
            pin.rows <= pin.items <= p.tape_limit and type(pin.root) is bytes and len(pin.root) == 32,
            'original rank checkpoint')
    require(type(proof) is Lookup and type(proof.levels) is tuple and len(proof.levels) == p.depth,
            'rank levels')
    x = pin.rows
    for depth, step in enumerate(proof.levels):
        require(type(step) is LevelProof, 'rank level')
        prefix = p.prefix(slot, depth)
        digit = p.prefix(slot, depth+1) % p.radix
        y, r = x-x%p.period, x%p.group
        count = 0
        if y:
            require(type(step.dense) is tuple and len(step.dense) == 2, 'missing snapshot')
            receipt, chunk = step.dense
            entry = authenticated(p, pin, receipt, b'D')
            require(entry.fields == (depth, prefix, y), 'snapshot coordinates')
            count = p.dense().count(entry.root, digit, chunk)
            require(count <= y, 'snapshot counter')
        else:
            require(step.dense is None, 'unexpected snapshot')
        expected = list(p.covering(x))
        require(type(step.catalogs) is tuple and len(step.catalogs) == len(expected), 'catalog cover')
        for (start, size), pair in zip(expected, step.catalogs):
            require(type(pair) is tuple and len(pair) == 2, 'catalog opening')
            receipt, bounds = pair
            entry = manifest(p, pin, receipt, (depth, prefix, start, size))
            count += p.sorted(size).frequency(entry.root, digit, bounds)
        z = x-r
        end = -1
        if r and z:
            entry = manifest(p, pin, step.last_base, (depth, prefix, z-p.group, p.group))
            end = entry.fields[-1]
        else:
            require(step.last_base is None, 'unexpected tail anchor')
        require(type(step.tail) is tuple and len(step.tail) == r, 'tail cardinality')
        for receipt in step.tail:
            row, seen, rank = authenticated(p, pin, receipt, b'P').fields
            require(end < row < pin.rows and seen < pin.slots and rank > 0 and
                    p.prefix(seen, depth) == prefix, 'tail row order or prefix')
            end = row
            count += p.prefix(seen, depth+1) % p.radix == digit
        require(0 < count <= x, 'allocated prefix count')
        x = count
    row, seen, rank = authenticated(p, pin, proof.posting, b'P').fields
    require(seen == slot and rank == x and row < pin.rows, 'final posting')
    return row
