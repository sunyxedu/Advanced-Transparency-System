"""Exact FIFO/archive comparator with detached original-root batch proofs.

Diagnostic typed bytes and Python storage, not a deployed cryptosystem or a
native allocator. Pins are already authenticated and semantically replayed.
Directory hashes process their ENTIRE variable-width input; bytes are counted.
"""

from collections import Counter, deque
from dataclasses import dataclass, field
from hashlib import sha256, shake_256


def require(ok, message='invalid FIFO proof'):
    if not ok:
        raise ValueError(message)


def natural(x):
    return type(x) is int and x >= 0


@dataclass(frozen=True)
class Profile:
    bits: int = 16
    digit_bits: int = 2
    pack: int = 2
    threshold: int = 8
    digest_bytes: int = 32
    clamp: int = 0
    _context: bytes = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        require(all(type(x) is int for x in vars(self).values()), 'profile integers')
        require(8 <= self.bits <= 64 and 1 <= self.digit_bits <= 5 and
                self.bits % self.digit_bits == 0, 'word/degree profile')
        require(self.digest_bytes in (16, 32, 64) and
                1 <= self.pack <= 8*self.digest_bytes//self.bits and
                self.degree*self.pack <= self.threshold < 1 << (self.bits-2),
                'packing/threshold profile')
        require(self.clamp in (0, 1), 'capacity policy')
        fields = (self.bits, self.digit_bits, self.pack, self.threshold, self.digest_bytes)
        if self.clamp:
            fields += ('slot-capacity-v1',)
        object.__setattr__(self, '_context', sha256(b'ats/fifo-profile/v1\0'+str(fields).encode()).digest())

    @property
    def degree(self):
        return 1 << self.digit_bits

    @property
    def word_bytes(self):
        return (self.bits+7)//8

    @property
    def context(self):
        return self._context

    def threshold_at(self, height):
        require(natural(height) and height*self.digit_bits <= self.bits, 'node height')
        if self.clamp and height:
            return min(self.threshold, self.pack << (self.digit_bits*height))
        return self.threshold  # A leaf consumes its whole incoming group.

    def number(self, value):
        require(natural(value) and value < 1 << self.bits, 'word overflow')
        return value.to_bytes(self.word_bytes, 'big')

    def optional(self, digest):
        require(digest is None or (type(digest) is bytes and len(digest) == self.digest_bytes))
        return b'\0' if digest is None else b'\1'+digest

    def digest(self, body, work=None):
        data = b'ats/fifo-body/v1\0'+self.context+body
        if work is not None:
            work['hash_calls'] += 1
            work['hash_input_bytes'] += len(data)
        return shake_256(data).digest(self.digest_bytes)


class Reader:
    def __init__(self, profile, body, tag, maximum):
        require(type(body) is bytes and 1 <= len(body) <= maximum and body[:1] == tag)
        self.p, self.body, self.at = profile, body, 1

    def take(self, count):
        end = self.at+count
        require(end <= len(self.body))
        out, self.at = self.body[self.at:end], end
        return out

    def number(self):
        out = int.from_bytes(self.take(self.p.word_bytes), 'big')
        require(out < 1 << self.p.bits)
        return out

    def optional(self):
        flag = self.take(1)
        require(flag in (b'\0', b'\1'))
        return None if flag == b'\0' else self.take(self.p.digest_bytes)

    def finish(self):
        require(self.at == len(self.body), 'trailing body bytes')


@dataclass(frozen=True)
class Chunk:
    body: bytes
    digest: bytes
    pairs: tuple
    previous: object


@dataclass(frozen=True)
class Directory:
    body: bytes
    digest: bytes
    children: tuple


@dataclass(frozen=True)
class Header:
    body: bytes
    digest: bytes
    lo: int
    height: int
    last: int
    chain: Chunk | None
    directory: Directory | None


@dataclass
class Node:
    lo: int
    height: int
    last: int = -1
    generation: int = 0
    pending: deque = field(default_factory=deque)
    children: dict = field(default_factory=dict)
    full: Chunk | None = None
    full_count: int = 0
    tail: list = field(default_factory=list)
    chain: Chunk | None = None
    directory: Directory | None = None
    header: Header | None = None


@dataclass(frozen=True)
class Pin:
    profile: Profile
    rows: int
    slots: int
    height: int
    root: bytes | None

    @property
    def capacity(self):
        return 1 << (self.profile.digit_bits*self.height)


@dataclass(frozen=True)
class Snapshot:
    pin: Pin
    root: Header | None


@dataclass(frozen=True)
class Frame:
    header: bytes
    directory: bytes | None
    chunks: tuple


class Tree:
    def __init__(self, profile=Profile()):
        self.p, self.root, self.rows, self.slots = profile, None, 0, 0
        self.height, self.detached = 0, False
        self.headers, self.chunks, self.directories = [], [], []
        self.work, self.moves, self.initial_heights = Counter(), [], []
        self.fresh_start, self.fresh_arrivals = None, Counter()

    def _header(self, node):
        w, optional = self.p.number, self.p.optional
        if node.height == 0:
            body = b'L'+w(node.lo)+w(node.last)
        else:
            body = (b'H'+b''.join(w(x) for x in
                     (node.lo, node.height, node.last, node.generation, len(node.pending)))+
                    optional(node.chain.digest if node.chain else None)+
                    optional(node.directory.digest if node.directory else None))
        h = Header(body, self.p.digest(body, self.work), node.lo, node.height,
                   node.last, node.chain, node.directory)
        node.header = h
        self.headers.append(h)

    def _directory(self, node):
        children = tuple(node.children[i].header if i in node.children else None
                         for i in range(self.p.degree))
        body = (b'D'+self.p.number(node.lo)+self.p.number(node.height)+
                b''.join(self.p.optional(x.digest if x else None) for x in children))
        d = Directory(body, self.p.digest(body, self.work), children)
        self.directories.append(d)
        self.work['directory_slots'] += self.p.degree
        node.directory = d

    def _chunk(self, node, pairs):
        previous = node.full
        body = (b'C'+b''.join(self.p.number(x) for x in
                 (node.lo, node.height, node.generation, node.full_count, len(pairs)))+
                self.p.optional(previous.digest if previous else None)+
                b''.join(self.p.number(x) for pair in pairs for x in pair))
        c = Chunk(body, self.p.digest(body, self.work), tuple(pairs), previous)
        self.chunks.append(c)
        self.work['chunk_pair_copies'] += len(pairs)
        node.chain = c
        return c

    def _append_chunks(self, node, pairs):
        at, p = 0, self.p.pack
        if node.tail and pairs:
            take = min(p-len(node.tail), len(pairs))
            node.tail = node.tail+pairs[:take]
            at = take
            c = self._chunk(node, node.tail)
            if len(node.tail) < p:
                return
            node.full, node.full_count, node.tail = c, node.full_count+p, []
        while len(pairs)-at >= p:
            c = self._chunk(node, pairs[at:at+p])
            node.full, node.full_count = c, node.full_count+p
            at += p
        if at < len(pairs):
            node.tail = pairs[at:]
            self._chunk(node, node.tail)

    def _receive(self, node, lo, height, pairs, root_call=False):
        capacity = self.p.threshold_at(height)
        require(0 < len(pairs) <= capacity)
        self.work['root_receives' if root_call else 'child_receives'] += 1
        self.work['pair_arrivals'] += len(pairs)
        if self.fresh_start is not None:
            self.fresh_arrivals[height] += sum(row >= self.fresh_start for _, row in pairs)
        if node is None:
            node = Node(lo, height)
        require(node.lo == lo and node.height == height and node.last < pairs[0][1])
        require(all(a[1] < b[1] for a, b in zip(pairs, pairs[1:])))
        node.last = pairs[-1][1]
        if height == 0:
            require(all(slot == lo for slot, _ in pairs))
            self._header(node)
            return node
        self._append_chunks(node, pairs)
        node.pending.extend(pairs)
        if len(node.pending) >= capacity:
            self.work['flushes'] += 1
            self.work['flush_capacity_sum'] += capacity
            self.work[f'flushes_height_{height}'] += 1
            groups = [[] for _ in range(self.p.degree)]
            shift = self.p.digit_bits*(height-1)
            for _ in range(capacity):
                slot, row = node.pending.popleft()
                groups[(slot-lo) >> shift].append((slot, row))
                self.moves[row] += 1
                self.work['moved_pairs'] += 1
            for i, incoming in enumerate(groups):
                if incoming:
                    child_capacity = self.p.threshold_at(height-1)
                    self.work['split_receives'] += (len(incoming)-1)//child_capacity
                    for at in range(0, len(incoming), child_capacity):
                        node.children[i] = self._receive(node.children.get(i),
                            lo+(i << shift), height-1, incoming[at:at+child_capacity])
            self._directory(node)
            node.generation += 1
            node.full, node.full_count, node.tail, node.chain = None, 0, [], None
            before = len(self.chunks)
            self._append_chunks(node, list(node.pending))
            self.work['reset_chunks'] += len(self.chunks)-before
        require(len(node.pending) < capacity)
        self._header(node)
        return node

    def append(self, slot):
        require(not self.detached and natural(slot) and slot <= self.slots and
                self.rows+1 < 1 << self.p.bits and slot < 1 << self.p.bits,
                'assignment rejected before mutation')
        row = self.rows
        if slot >= 1 << (self.height*self.p.digit_bits):
            self.height += 1
            require(self.height*self.p.digit_bits <= self.p.bits)
            node = Node(0, self.height, last=row-1)
            node.children[0] = self.root
            self._directory(node)
            self._header(node)
            self.root = node
            self.work['growths'] += 1
        self.rows += 1
        self.slots += int(slot == self.slots)
        self.moves.append(0)
        self.initial_heights.append(self.height)
        self.root = self._receive(self.root, 0, self.height, [(slot, row)], True)
        return self.snapshot()

    def snapshot(self):
        require(not self.detached)
        head = self.root.header if self.root else None
        return Snapshot(Pin(self.p, self.rows, self.slots, self.height,
                            head.digest if head else None), head)

    def image(self):
        require(not self.detached)

        def walk(node):
            if node is None:
                return {}
            if not node.height:
                return {node.lo: node.last}
            out = {}
            for child in node.children.values():
                out.update(walk(child))
            out.update(node.pending)
            return out
        return walk(self.root)

    def accounting(self):
        r, b, p, B = self.rows, self.p.threshold, self.p.pack, self.p.degree
        f, j, g = (self.work[x] for x in ('flushes', 'child_receives', 'growths'))
        moved = self.work['moved_pairs']
        assert sum(self.moves) == self.work['flush_capacity_sum'] == moved
        assert sum(self.p.threshold_at(h)*self.work[f'flushes_height_{h}']
                   for h in range(1, self.height+1)) == moved
        assert all(a <= h for a, h in zip(self.moves, self.initial_heights))
        assert moved <= sum(self.initial_heights)
        assert j <= B*f+self.work['split_receives']
        assert B*p*self.work['split_receives'] <= moved
        if not self.p.clamp:
            assert moved == b*f and self.work['split_receives'] == 0
        assert self.work['pair_arrivals'] == r+moved
        assert len(self.headers) == r+j+g
        assert len(self.directories) == f+g
        assert self.work['directory_slots'] == B*(f+g)
        assert p*len(self.chunks) <= p*(r+2*j+f)+2*moved
        assert self.work['chunk_pair_copies'] <= p*len(self.chunks)
        return {**self.work, 'headers': len(self.headers), 'chunks': len(self.chunks),
                'directories': len(self.directories)}

    def detach(self):
        self.root, self.detached = None, True


def checked_requests(pin, requests):
    require(type(pin) is Pin and type(pin.profile) is Profile)
    p = pin.profile
    require(natural(pin.rows) and natural(pin.slots) and natural(pin.height) and
            pin.slots <= pin.rows < 1 << p.bits and
            pin.height == ((max(1, pin.slots)-1).bit_length()+p.digit_bits-1)//p.digit_bits)
    require((pin.root is None) == (pin.rows == 0))
    p.optional(pin.root)
    require(type(requests) is tuple and all(natural(s) and s < pin.capacity for s in requests))
    require(all(a < b for a, b in zip(requests, requests[1:])), 'canonical query order')


def sorted_pairs(rows, work):
    out, width = list(rows), 1
    while width < len(out):
        merged = []
        for start in range(0, len(out), 2*width):
            i, j = start, min(start+width, len(out))
            left_end, right_end = j, min(start+2*width, len(out))
            while i < left_end and j < right_end:
                work['sort_comparisons'] += 1
                if out[i][0] <= out[j][0]:
                    merged.append(out[i]); i += 1
                else:
                    merged.append(out[j]); j += 1
            merged.extend(out[i:left_end]); merged.extend(out[j:right_end])
        out, width = merged, width*2
    return out


UNSET = object()


def resolve(rows, requests, begin, end, answers, work):
    count = sum(answers[i] is UNSET for i in range(begin, end))
    if not rows:
        return
    if count <= (len(rows)+1).bit_length():
        work['scan_nodes'] += 1
        for i in range(begin, end):
            if answers[i] is not UNSET:
                continue
            for slot, row in reversed(rows):
                work['scan_comparisons'] += 1
                if slot == requests[i]:
                    answers[i] = row
                    break
    else:
        work['sort_nodes'] += 1
        ordered, latest = sorted_pairs(rows, work), []
        for pair in ordered:
            if latest and latest[-1][0] == pair[0]:
                latest[-1] = pair
            else:
                latest.append(pair)
        at = 0
        for i in range(begin, end):
            if answers[i] is not UNSET:
                continue
            while at < len(latest) and latest[at][0] < requests[i]:
                at += 1
                work['merge_comparisons'] += 1
            work['merge_comparisons'] += 1
            if at < len(latest) and latest[at][0] == requests[i]:
                answers[i] = latest[at][1]


def unresolved_groups(p, lo, height, requests, begin, end, answers, work):
    out, shift = [], p.digit_bits*(height-1)
    for i in range(begin, end):
        work['dispatch_visits'] += 1
        if answers[i] is not UNSET:
            continue
        side = (requests[i]-lo) >> shift
        if out and out[-1][0] == side:
            out[-1][2] = i+1
        else:
            out.append([side, i, i+1])
    return out


def prove_batch(snapshot, requests, work=None):
    checked_requests(snapshot.pin, requests)
    p, work = snapshot.pin.profile, Counter() if work is None else work
    answers, frames = [UNSET]*len(requests), []

    def walk(head, begin, end):
        if head is None:
            for i in range(begin, end):
                if answers[i] is UNSET:
                    answers[i] = None
            return
        chunks, groups, current = [], [], head.chain
        while current:
            chunks.append(current.body); groups.append(current.pairs)
            current = current.previous
        frames.append(Frame(head.body, head.directory.body if head.directory else None,
                            tuple(chunks)))
        work['frames'] += 1
        if head.height == 0:
            for i in range(begin, end):
                if answers[i] is UNSET:
                    answers[i] = head.last
            return
        rows = [pair for group in reversed(groups) for pair in group]
        resolve(rows, requests, begin, end, answers, work)
        routes = unresolved_groups(p, head.lo, head.height, requests, begin, end, answers, work)
        for side, first, last in routes:
            child = head.directory.children[side] if head.directory else None
            walk(child, first, last)
    if requests:
        walk(snapshot.root, 0, len(requests))
    return tuple(frames)


def decode_frame(p, frame, expected, lo, height, ceiling, work):
    require(type(frame) is Frame and type(frame.chunks) is tuple)
    w, d = p.word_bytes, p.digest_bytes
    require(type(frame.header) is bytes and len(frame.header) <= 1+5*w+2*(1+d))
    require(p.digest(frame.header, work) == expected, 'header binding')
    if height == 0:
        r = Reader(p, frame.header, b'L', 1+2*w)
        got_lo, row = r.number(), r.number(); r.finish()
        require(got_lo == lo and row <= ceiling and not frame.chunks and frame.directory is None)
        return row, (), None
    r = Reader(p, frame.header, b'H', 1+5*w+2*(1+d))
    got_lo, got_h, last, generation, length = (r.number() for _ in range(5))
    chain, directory = r.optional(), r.optional(); r.finish()
    require((got_lo, got_h) == (lo, height) and last <= ceiling and
            generation <= last+1 and length < p.threshold_at(height) and
            (chain is None) == (length == 0))
    children = None
    if directory is None:
        require(frame.directory is None)
    else:
        require(type(frame.directory) is bytes and len(frame.directory) <= 1+2*w+p.degree*(1+d))
        require(p.digest(frame.directory, work) == directory, 'directory binding')
        r = Reader(p, frame.directory, b'D', 1+2*w+p.degree*(1+d))
        require((r.number(), r.number()) == (lo, height))
        children = tuple(r.optional() for _ in range(p.degree)); r.finish()
    require(len(frame.chunks) <= (p.threshold_at(height)+p.pack-2)//p.pack)
    remaining, groups = length, []
    for index, blob in enumerate(frame.chunks):
        require(chain is not None and type(blob) is bytes and
                len(blob) <= 1+5*w+(1+d)+2*p.pack*w)
        require(p.digest(blob, work) == chain, 'chunk binding')
        r = Reader(p, blob, b'C', 1+5*w+(1+d)+2*p.pack*w)
        c_lo, c_h, c_gen, start, count = (r.number() for _ in range(5))
        chain = r.optional()
        require((c_lo, c_h, c_gen) == (lo, height, generation) and
                1 <= count <= p.pack and (index == 0 or count == p.pack) and
                start % p.pack == 0 and start+count == remaining)
        pairs = tuple((r.number(), r.number()) for _ in range(count)); r.finish()
        require(all(lo <= slot < lo+(1 << (p.digit_bits*height)) and row <= last
                    for slot, row in pairs))
        groups.append(pairs)
        remaining = start
    require(chain is None and remaining == 0, 'missing or excess chunks')
    rows = tuple(pair for group in reversed(groups) for pair in group)
    require(all(a[1] < b[1] for a, b in zip(rows, rows[1:])), 'chronology')
    work['decoded_pairs'] += len(rows)
    return last, rows, children


def verify_batch(pin, requests, packet, work=None):
    """No producer, current state, archive, later root or private pointer."""
    checked_requests(pin, requests)
    require(type(packet) is tuple)
    p, work = pin.profile, Counter() if work is None else work
    answers, cursor = [UNSET]*len(requests), 0

    def walk(expected, lo, height, ceiling, begin, end):
        nonlocal cursor
        if expected is None:
            for i in range(begin, end):
                if answers[i] is UNSET:
                    answers[i] = None
            return
        require(cursor < len(packet), 'missing frame')
        frame, cursor = packet[cursor], cursor+1
        last, rows, children = decode_frame(p, frame, expected, lo, height, ceiling, work)
        if height == pin.height:
            require(last == pin.rows-1, 'original root count')
        work['frames'] += 1
        if not height:
            for i in range(begin, end):
                if answers[i] is UNSET:
                    require(requests[i] == lo)
                    answers[i] = last
            return
        work['internal_nodes'] += 1
        work['depth_'+str(pin.height-height)] += 1
        resolve(rows, requests, begin, end, answers, work)
        routes = unresolved_groups(p, lo, height, requests, begin, end, answers, work)
        del rows
        for side, first, last_index in routes:
            walk(children[side] if children else None,
                 lo+(side << (p.digit_bits*(height-1))), height-1, last, first, last_index)
    if requests:
        walk(pin.root, 0, pin.height, pin.rows-1, 0, len(requests))
    require(cursor == len(packet) and all(x is not UNSET for x in answers), 'extra frames')
    return tuple(answers)


def packet_bytes(packet):
    # Bodies only; enclosing transport lengths are a separate constant-per-frame
    # allowance. This does not label Python object sizes as encoded wire bytes.
    return sum(len(f.header)+(len(f.directory) if f.directory is not None else 0)+
               sum(map(len, f.chunks)) for f in packet)
