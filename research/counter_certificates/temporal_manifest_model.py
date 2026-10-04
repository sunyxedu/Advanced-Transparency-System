"""Executable temporal-manifest relation model with independent raw replay.

Packed integers describe actual helper encodings. Python big-int popcount and
selection are diagnostic routines, NOT constant-time succinct RAM primitives.
This is not a native memory/runtime implementation or a signature protocol.
"""
from collections import deque

import temporal_manifest_wire as w


class CyclicTable(ValueError):
    pass


def levels(profile, leaves, tag):
    assert leaves and len(leaves) & (len(leaves)-1) == 0
    result = [leaves]
    while len(result[-1]) > 1:
        row = result[-1]
        result.append([w.digest(tag, profile, row[i], row[i+1]) for i in range(0, len(row), 2)])
    return result


def path(tree, index):
    result = []
    for row in tree[:-1]:
        result.append(row[index ^ 1])
        index //= 2
    return result


def set_encoding(profile, distinct, cells):
    _, vertices, blocks = w.geometry(distinct)
    assert len(cells) == vertices
    packed = sum(cell << (2*i) for i, cell in enumerate(cells))
    payloads = [((packed >> (256*i)) & ((1 << 256)-1)).to_bytes(32, 'little').hex() for i in range(blocks)]
    tree = levels(profile, [w.digest('set-block', profile, vertices, i, payload)
                            for i, payload in enumerate(payloads)], 'set-node')
    return packed, payloads, tree


def producer_cells(profile, keys, seed):
    part, vertices, _ = w.geometry(len(keys))
    edges = [w.endpoints(profile, seed, key, part) for key in keys]
    parents = list(range(vertices))

    def find(vertex):
        while vertex != parents[vertex]:
            parents[vertex] = parents[parents[vertex]]
            vertex = parents[vertex]
        return vertex

    for x, y in edges:
        x, y = find(x), find(y)
        if x == y:
            raise CyclicTable('producer found a cycle')
        parents[x] = y
    adjacency = [[] for _ in range(vertices)]
    for x, y in edges:
        adjacency[x].append(y)
        adjacency[y].append(x)
    cells, seen = [0]*vertices, set()
    for root in range(vertices):
        if root in seen:
            continue
        seen.add(root)
        stack = [(root, -1)]
        while stack:
            parent, previous = stack.pop()
            for child in adjacency[parent]:
                if child != previous:
                    assert child not in seen
                    seen.add(child)
                    cells[child] = ((cells[parent] & 1) ^ int(child >= part)) | 2
                    stack.append((child, parent))
    return cells


def audit_cells(profile, source_keys, seed):
    """BFS with edge identities; no producer table, inverse or union-find."""
    distinct_keys = list(dict.fromkeys(source_keys))
    part, vertices, _ = w.geometry(len(distinct_keys))
    graph = [[] for _ in range(vertices)]
    for edge, key in enumerate(distinct_keys):
        x, y = w.endpoints(profile, seed, key, part)
        graph[x].append((y, edge))
        graph[y].append((x, edge))
    values, discovered = [0]*vertices, [False]*vertices
    for root in range(vertices):
        if discovered[root]:
            continue
        discovered[root] = True
        queue = deque([(root, -1)])
        while queue:
            parent, parent_edge = queue.popleft()
            for child, edge in graph[parent]:
                if edge == parent_edge:
                    continue
                if discovered[child]:
                    raise CyclicTable('auditor found a cycle')
                discovered[child] = True
                orientation = (values[parent] & 1) ^ (0 if child < part else 1)
                values[child] = orientation+2
                queue.append((child, edge))
    return len(distinct_keys), values


def select_one(bits, ordinal):
    assert 0 <= ordinal < bits.bit_count()
    low, high = 0, bits.bit_length()-1
    while low < high:
        middle = (low+high)//2
        if (bits & ((1 << (middle+1))-1)).bit_count() > ordinal:
            high = middle
        else:
            low = middle+1
    return low


class Representatives:
    def __init__(self, universe, positions):
        self.universe, self.count = universe, len(positions)
        self.width = (universe//self.count).bit_length()-1
        self.low = sum((p & ((1 << self.width)-1)) << (i*self.width) for i, p in enumerate(positions))
        self.high = sum(1 << ((p >> self.width)+i) for i, p in enumerate(positions))
        self.high_length = (universe >> self.width)+self.count+1
        assert self.high.bit_length() <= self.high_length <= 3*self.count+1
        assert all(self.select(i) == p for i, p in enumerate(positions))

    def select(self, ordinal):
        assert 0 <= ordinal < self.count
        low = (self.low >> (ordinal*self.width)) & ((1 << self.width)-1)
        return ((select_one(self.high, ordinal)-ordinal) << self.width)+low


class Inverse:
    def __init__(self, permutation):
        self.count = len(permutation)
        self.stride, self.width = self.count.bit_length(), (self.count-1).bit_length()
        seen, shortcuts = set(), {}
        for start in range(self.count):
            if start in seen:
                continue
            cycle, at = [], start
            while at not in seen:
                assert 0 <= at < self.count
                seen.add(at)
                cycle.append(at)
                at = permutation[at]
            assert at == start
            if len(cycle) >= self.stride:
                sampled = cycle[::self.stride]
                for i, vertex in enumerate(sampled):
                    shortcuts[vertex] = sampled[i-1]
        vertices = sorted(shortcuts)
        self.marks = sum(1 << v for v in vertices)
        self.pointers = sum(shortcuts[v] << (i*self.width) for i, v in enumerate(vertices))
        assert len(vertices)*self.width*self.stride <= 2*self.count*self.width

    def invert(self, target, forward):
        assert 0 <= target < self.count
        at, calls = target, 0
        for _ in range(min(self.stride, self.count)):
            if (self.marks >> at) & 1:
                rank = (self.marks & ((1 << at)-1)).bit_count()
                at = (self.pointers >> (rank*self.width)) & ((1 << self.width)-1)
                for _ in range(min(self.stride, self.count)):
                    if not 0 <= at < self.count:
                        return None, calls
                    successor = forward(at)
                    calls += 1
                    if successor == target:
                        return at, calls
                    at = successor
                return None, calls
            successor = forward(at)
            calls += 1
            if successor == target:
                return at, calls
            at = successor
            if not 0 <= at < self.count:
                return None, calls
        return None, calls


class Table:
    def __init__(self, profile, begin, end, key_at, seed):
        first = {}
        for position in range(begin, end):
            first.setdefault(key_at(position), position-begin)
        keys = list(first)
        cells = producer_cells(profile, keys, seed)
        self.profile, self.begin, self.end, self.distinct, self.seed = profile, begin, end, len(keys), seed
        self.packed, self.payloads, self.tree = set_encoding(profile, len(keys), cells)
        self.occupied = sum(1 << i for i, cell in enumerate(cells) if cell & 2)
        assert self.occupied.bit_count() == len(keys)
        self.representatives = Representatives(end-begin, list(first.values()))
        permutation = [self.rank(self.slot(key)[0]) for key in keys]
        self.inverse = Inverse(permutation)
        # The full key/position/permutation vectors above are constructor scratch
        # and are not retained by Table or any callback stored in it.

    @property
    def descriptor(self):
        return [self.distinct, self.seed, self.tree[-1][0]]

    def rank(self, vertex):
        return (self.occupied & ((1 << vertex)-1)).bit_count()

    def slot(self, key):
        part, _, _ = w.geometry(self.distinct)
        ends = w.endpoints(self.profile, self.seed, key, part)
        cells = [(self.packed >> (2*v)) & 3 for v in ends]
        side = (cells[0] ^ cells[1]) & 1
        return ends[side], bool(cells[side] & 2)

    def open(self, key):
        part, _, _ = w.geometry(self.distinct)
        return [[v//128, self.payloads[v//128], path(self.tree, v//128)]
                for v in w.endpoints(self.profile, self.seed, key, part)]

    def owner(self, vertex, key_at):
        assert (self.occupied >> vertex) & 1

        def forward(ordinal):
            position = self.begin+self.representatives.select(ordinal)
            selected, occupied = self.slot(key_at(position))
            assert occupied
            return self.rank(selected)

        ordinal, calls = self.inverse.invert(self.rank(vertex), forward)
        assert ordinal is not None and calls <= self.inverse.stride
        position = self.begin+self.representatives.select(ordinal)
        assert self.slot(key_at(position)) == (vertex, True)
        return position, calls

    def bit_fields(self):
        _, vertices, _ = w.geometry(self.distinct)
        representatives = self.representatives.count*self.representatives.width+self.representatives.high_length
        inverse = self.inverse.count+self.inverse.marks.bit_count()*self.inverse.width
        return dict(public_cells=2*vertices, private_occupancy_rank_payload=vertices,
                    representatives=representatives, inverse=inverse,
                    public_block_bits=256*len(self.payloads), merkle_hashes=sum(map(len, self.tree)))


class Manifest:
    def __init__(self, profile, end, descriptors, tables=None):
        self.profile, self.end, self.descriptors, self.tables = profile, end, descriptors, tables
        count = len(descriptors)
        leaves = [w.digest('manifest-entry', profile, end, count, i, entry) for i, entry in enumerate(descriptors)]
        for i in range(count, 1 << (count-1).bit_length()):
            leaves.append(w.digest('manifest-pad', profile, end, count, i))
        self.tree = levels(profile, leaves, 'manifest-node')
        self.root = w.digest('manifest-root', profile, end, count, self.tree[-1][0])


class Chronicle:
    """Producer: immutable perfect nodes plus one retained root per prefix."""
    def __init__(self, parent, empty):
        self.parent, self.empty = parent, empty
        self.nodes, self.frontier, self.roots = {}, [], [empty]
        self.count = 0

    def append(self, leaf):
        start, level, value = self.count, 0, leaf
        self.nodes[start, level] = value
        while self.frontier and self.frontier[-1][1] == level:
            left_start, _, left = self.frontier.pop()
            value, start, level = self.parent(left, value), left_start, level+1
            self.nodes[start, level] = value
        self.frontier.append((start, level, value))
        self.count += 1
        root = self.frontier[-1][2]
        for _, _, left in reversed(self.frontier[:-1]):
            root = self.parent(left, root)
        self.roots.append(root)
        assert len(self.nodes) == 2*self.count-self.count.bit_count()
        return root

    def range_root(self, start, count):
        if count & (count-1) == 0:
            assert count > 0 and start % count == 0
            return self.nodes[start, count.bit_length()-1]
        split = 1 << ((count-1).bit_length()-1)
        return self.parent(self.range_root(start, split), self.range_root(start+split, count-split))

    def inclusion(self, count, position):
        assert 0 <= position < count <= self.count

        def walk(start, length):
            if length == 1:
                return []
            split = 1 << ((length-1).bit_length()-1)
            if position < start+split:
                return walk(start, split)+[self.range_root(start+split, length-split)]
            return walk(start+split, length-split)+[self.range_root(start, split)]
        return walk(0, count)

    def consistency(self, first, second):
        assert 0 <= first <= second <= self.count
        if first == 0 or first == second:
            return []

        def walk(start, old_size, new_size, supplied):
            if old_size == new_size:
                return [] if supplied else [self.range_root(start, new_size)]
            split = 1 << ((new_size-1).bit_length()-1)
            if old_size <= split:
                return walk(start, old_size, split, supplied)+[self.range_root(start+split, new_size-split)]
            return walk(start+split, old_size-split, new_size-split, False)+[self.range_root(start, split)]
        return walk(0, first, second, True)


class AuditFrontier:
    """Auditor: occupied binary height slots, no old nodes or producer roots."""
    def __init__(self, parent, empty):
        self.parent, self.empty, self.count, self.slots = parent, empty, 0, []

    def append(self, value):
        height, carry = 0, self.count
        while carry & 1:
            value = self.parent(self.slots[height], value)
            self.slots[height] = None
            height += 1
            carry >>= 1
        if height == len(self.slots):
            self.slots.append(value)
        else:
            self.slots[height] = value
        self.count += 1

    def root(self):
        value = None
        for slot in self.slots:
            if slot is not None:
                value = slot if value is None else self.parent(slot, value)
        return self.empty if value is None else value


def births(profile, end):
    _, _, radix = w.parameters(profile)
    child, level = 1, 1
    while child <= end and end % child == 0:
        start = ((end-1)//(radix*child))*(radix*child)
        completed = (end-start)//child
        yield [level, start, 'P', completed]
        if completed == radix:
            for index in range(1, radix):
                yield [level, start, 'Q', index]
        child, level = child*radix, level+1


class Archive:
    def __init__(self, profile, max_trials=64):
        w.parameters(profile)
        assert max_trials > 0
        self.profile, self.max_trials, self.failed = profile, max_trials, False
        self.raw_records, self.events, self.heads, self.manifests = [], [], {}, [None]
        self.raw = Chronicle(w.raw_parent, w.raw_empty())
        self.source = Chronicle(lambda l, r: w.digest('source-node', profile, l, r), w.digest('source-empty', profile))
        self.checkpoints = [w.checkpoint(profile, 0, 0, self.raw.empty, self.source.empty)]
        self.table_count = self.row_visits = self.trials = self.owner_calls = 0

    def current(self):
        if self.failed:
            raise ValueError('failed producer cannot publish')
        return self.checkpoints[-1][:]

    def append(self, raw_input, sampler=None):
        if self.failed:
            raise ValueError('failed producer cannot append')
        try:
            raw = bytes(raw_input)
            keys, record_hash = w.project(self.profile, raw)
            w.require(self.raw.count < w.MAX_COUNT and len(self.events)+len(keys) <= w.MAX_COUNT)
            raw_position, old_event_count = self.raw.count, self.source.count
            self.raw_records.append(raw)
            seeds = []
            for key in keys:
                position = len(self.events)
                count, previous = self.heads.get(key, (0, w.chain_empty(self.profile, key)))
                chain = w.chain_next(self.profile, key, previous, position, raw_position, record_hash, count+1)
                event = [position, key, record_hash, count+1, chain, raw_position]
                self.events.append(event)
                self.heads[key] = count+1, chain
                descriptors, tables = [], []
                for ref in births(self.profile, position+1):
                    begin, end = w.interval(self.profile, ref)
                    for attempt in range(self.max_trials):
                        seed = (sampler(ref, attempt) if sampler else
                                w.digest('FIXTURE-SEED-NOT-SECURE', self.profile, ref, attempt))
                        if not w.is_hash(seed):
                            raise ValueError('missing or invalid table seed')
                        self.row_visits += end-begin
                        self.trials += 1
                        try:
                            table = Table(self.profile, begin, end, lambda p: self.events[p][1], seed)
                            break
                        except CyclicTable:
                            continue
                    else:
                        raise ValueError('table retry cap exhausted')
                    seeds.append(seed)
                    descriptors.append([ref, [begin, end], table.descriptor])
                    tables.append(table)
                    self.table_count += 1
                manifest = Manifest(self.profile, position+1, descriptors, tables)
                self.manifests.append(manifest)
                self.source.append(w.digest('source-leaf', self.profile, event, manifest.root))
            self.raw.append(record_hash)
            cp = w.checkpoint(self.profile, self.raw.count, self.source.count, self.raw.roots[-1], self.source.roots[-1])
            self.checkpoints.append(cp)
            return w.encode([1, raw_position, old_event_count, seeds]), cp[:]
        except BaseException:
            self.failed = True
            raise

    def source_open(self, cp, position):
        assert 0 <= position < cp[1]
        return [self.events[position], self.manifests[position+1].root, self.source.inclusion(cp[1], position)]

    def table_for(self, ref):
        _, end = w.interval(self.profile, ref)
        radix = 1 << self.profile[1]
        offset = (ref[0]-1)*radix+(ref[3] if ref[2] == 'Q' else 0)
        manifest = self.manifests[end]
        assert manifest.descriptors[offset][0] == ref
        return manifest, offset, manifest.tables[offset]

    def exclude(self, cp, key, ref):
        begin, _ = w.interval(self.profile, ref)
        if ref[0] == 0:
            assert self.events[begin][1] != key
            return ['leaf', self.source_open(cp, begin)]
        manifest, offset, table = self.table_for(ref)
        opening = [self.source_open(cp, manifest.end-1), manifest.descriptors[offset], path(manifest.tree, offset)]
        selected, occupied = table.slot(key)
        if not occupied:
            negative = [0, table.open(key)]
        else:
            position, calls = table.owner(selected, lambda p: self.events[p][1])
            self.owner_calls += calls
            assert self.events[position][1] != key
            negative = [1, table.open(key), self.source_open(cp, position), table.open(self.events[position][1])]
        return ['table', opening, negative]

    def latest(self, raw_count, key):
        cp = self.checkpoints[raw_count]
        head = next((event for event in reversed(self.events[:cp[1]]) if event[1] == key), None)
        lower = 0 if head is None else head[0]+1
        pieces = [self.exclude(cp, key, ref) for ref in w.cover(self.profile, lower, cp[1])]
        return w.encode([1, None if head is None else self.source_open(cp, head[0]), pieces,
                         None if head is None else self.raw_records[head[5]].hex()])

    def history(self, raw_count, key):
        cp = self.checkpoints[raw_count]
        return [[event[0], event[5], self.raw_records[event[5]].hex()]
                for event in self.events[:cp[1]] if event[1] == key]

    def extension(self, old_raw_count, new_raw_count):
        old, new = self.checkpoints[old_raw_count], self.checkpoints[new_raw_count]
        return w.encode([1, self.raw.consistency(old[0], new[0]), self.source.consistency(old[1], new[1])])


class Auditor:
    """Own-byte replay; no producer instance or private helper is accepted."""
    def __init__(self, profile):
        w.parameters(profile)
        self.profile, self.failed = profile, False
        self.keys, self.heads = [], {}
        self.raw = AuditFrontier(w.raw_parent, w.raw_empty())
        self.source = AuditFrontier(lambda l, r: w.digest('source-node', profile, l, r), w.digest('source-empty', profile))
        self.accepted_tables = self.row_visits = 0

    def current(self):
        if self.failed:
            raise ValueError('failed auditor cannot attest')
        return w.checkpoint(self.profile, self.raw.count, self.source.count, self.raw.root(), self.source.root())

    def append(self, own_raw_input, packet, advertised):
        if self.failed:
            raise ValueError('failed auditor cannot continue')
        try:
            w.checked_checkpoint(self.profile, advertised)
            raw = bytes(own_raw_input)
            keys, record_hash = w.project(self.profile, raw)
            data = w.decode(packet)
            w.shape(data, 4)
            version, raw_position, event_start, seeds = data
            w.require(type(version) is int and version == 1 and w.natural(raw_position) and
                      raw_position == self.raw.count and w.natural(event_start) and event_start == self.source.count)
            w.require(type(seeds) is list and all(w.is_hash(seed) for seed in seeds))
            cursor = 0
            for key in keys:
                position = len(self.keys)
                self.keys.append(key)
                count, previous = self.heads.get(key, (0, w.chain_empty(self.profile, key)))
                chain = w.chain_next(self.profile, key, previous, position, raw_position, record_hash, count+1)
                event = [position, key, record_hash, count+1, chain, raw_position]
                self.heads[key] = count+1, chain
                # Independent valuation/index enumeration, not births().
                end, radix = position+1, 1 << self.profile[1]
                completed_levels = w.valuation(radix, end)
                expected = radix*completed_levels+1
                descriptors = []
                for offset in range(expected):
                    h, within = divmod(offset, radix)
                    h += 1
                    child = radix**(h-1)
                    node_start = (end-1)//(radix*child)*(radix*child)
                    if within == 0:
                        r = (end-node_start)//child
                        ref, begin = [h, node_start, 'P', r], node_start
                    else:
                        ref, begin = [h, node_start, 'Q', within], node_start+within*child
                    w.require(cursor < len(seeds))
                    seed = seeds[cursor]
                    cursor += 1
                    self.row_visits += end-begin
                    distinct, cells = audit_cells(self.profile, self.keys[begin:end], seed)
                    _, _, tree = set_encoding(self.profile, distinct, cells)
                    descriptors.append([ref, [begin, end], [distinct, seed, tree[-1][0]]])
                    self.accepted_tables += 1
                manifest = Manifest(self.profile, end, descriptors)
                self.source.append(w.digest('source-leaf', self.profile, event, manifest.root))
            w.require(cursor == len(seeds))
            self.raw.append(record_hash)
            w.require(self.current() == advertised)
            return self.current()
        except BaseException:
            self.failed = True
            raise
