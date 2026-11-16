"""Exact original-root comparator with periodic private node snapshots.

This is a CR-hash d-ary layout, not the UOWHF memory-checker implementation.
Counters price full serialized hash inputs. Python maps/objects model private
addressing; their timings and memory footprints are not word-RAM evidence.
"""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256, shake_256


def natural(value, limit):
    return type(value) is int and 0 <= value < limit


@dataclass(frozen=True)
class Version:
    owner: object
    node: int
    cursor: int


class DeltaVectors:
    """d-field vectors; a complete snapshot after each d scalar edits."""

    def __init__(self, arity, word_bits=32):
        if not natural(arity, 1 << word_bits) or arity < 2:
            raise ValueError('invalid arity')
        self.d, self.limit, self.owner = arity, 1 << word_bits, object()
        self.nodes, self.work, self.editable = [], Counter(), True

    def create(self, fields):
        fields = tuple(fields)
        if not self.editable or len(fields) != self.d or len(self.nodes) >= self.limit:
            raise ValueError('invalid vector creation')
        node = len(self.nodes)
        self.nodes.append(dict(snapshots=[fields], changes=[], current=list(fields)))
        self.work['nodes'] += 1
        self.work['base_fields'] += self.d
        return Version(self.owner, node, 0)

    def checked(self, version):
        if (type(version) is not Version or version.owner is not self.owner or
                not natural(version.node, len(self.nodes))):
            raise ValueError('foreign vector version')
        node = self.nodes[version.node]
        if not natural(version.cursor, len(node['changes'])+1):
            raise ValueError('invalid historical cursor')
        return node

    def replace(self, version, edits):
        node = self.checked(version)
        edits = tuple(edits)
        if (not self.editable or version.cursor != len(node['changes']) or
                version.cursor+len(edits) >= self.limit or
                any(type(e) is not tuple or len(e) != 2 or
                    not natural(e[0], self.d) for e in edits)):
            raise ValueError('invalid current vector replacement')
        for index, value in edits:
            node['changes'].append((index, value))
            node['current'][index] = value
            self.work['delta_fields'] += 1
            if len(node['changes']) % self.d == 0:
                node['snapshots'].append(tuple(node['current']))
                self.work['snapshot_fields'] += self.d
        return Version(self.owner, version.node, len(node['changes']))

    def read(self, version, work=None):
        node = self.checked(version)
        start = version.cursor//self.d*self.d
        result = list(node['snapshots'][version.cursor//self.d])
        tail = node['changes'][start:version.cursor]
        for index, value in tail:
            result[index] = value
        if work is not None:
            work['reconstructed_fields'] += self.d
            work['replayed_deltas'] += len(tail)
            work['maximum_delta_tail'] = max(work['maximum_delta_tail'], len(tail))
        return tuple(result)

    def detach(self):
        for node in self.nodes:
            node['current'] = None
        self.editable = False


class Profile:
    def __init__(self, arity, word_bits=16, digest_bytes=32):
        if (not natural(arity, 65) or arity < 2 or
                word_bits not in (8, 16, 32, 64) or
                not natural(digest_bytes, 129) or digest_bytes < 16):
            raise ValueError('invalid finite profile')
        self.d, self.w, self.digest_bytes = arity, word_bits, digest_bytes
        self.word_bytes, self.limit = word_bits//8, 1 << word_bits
        self.max_height, self.capacity = 0, 1
        while self.capacity*arity <= self.limit:
            self.capacity *= arity
            self.max_height += 1
        encoded = arity.to_bytes(2, 'big')+bytes((word_bits, digest_bytes))
        self.context = sha256(b'ats/delta-node-comparator/v1\0'+encoded).digest()
        self.work, self.zeros = Counter(), []

    def word(self, value):
        if not natural(value, self.limit):
            raise ValueError('word overflow')
        return value.to_bytes(self.word_bytes, 'big')

    def digest(self, tag, body, kind):
        encoded = b'ats/delta-node-body/v1\0'+self.context+tag+body
        self.work['hash_calls'] += 1
        self.work['hash_input_bytes'] += len(encoded)
        self.work[kind+'_hash_calls'] += 1
        self.work[kind+'_hash_input_bytes'] += len(encoded)
        return shake_256(encoded).digest(self.digest_bytes)

    def leaf(self, value, kind='leaf'):
        body = b'\0' if value is None else b'\1'+self.word(value)
        return self.digest(b'L', body, kind)

    def branch(self, level, children, kind='branch'):
        if (not natural(level, self.max_height+1) or not level or
                len(children) != self.d or
                any(type(x) is not bytes or len(x) != self.digest_bytes for x in children)):
            raise ValueError('invalid branch body')
        return self.digest(b'N', self.word(level)+b''.join(children), kind)

    def zero(self, level):
        if not natural(level, self.max_height+1):
            raise ValueError('invalid empty height')
        if not self.zeros:
            self.zeros.append(self.leaf(None, 'empty'))
        while len(self.zeros) <= level:
            self.zeros.append(self.branch(len(self.zeros), (self.zeros[-1],)*self.d, 'empty'))
        return self.zeros[level]


@dataclass(frozen=True)
class Leaf:
    value: int
    digest: bytes


@dataclass(frozen=True)
class Branch:
    level: int
    version: Version
    digest: bytes


@dataclass(frozen=True)
class Edge:
    digest: bytes
    target: object


@dataclass(frozen=True)
class Pin:
    context: bytes
    height: int
    used: int
    writes: int
    digest: bytes


@dataclass(frozen=True)
class Snapshot:
    pin: Pin
    advice: object


@dataclass(frozen=True)
class Proof:
    branches: tuple
    value: object


class Tree:
    def __init__(self, profile):
        self.p = profile
        self.archive = DeltaVectors(profile.d, profile.w)
        self.current, self.pending = {}, {}
        self.height = self.used = self.writes = 0
        self.work, self.batches, self.snapshots = Counter(), [], []

    def assign(self, index, value):
        if (self.current is None or not natural(index, self.p.capacity) or
                not natural(value, self.p.limit) or self.writes+1 >= self.p.limit):
            raise ValueError('invalid assignment')
        self.pending[index] = value
        self.used = max(self.used, index+1)
        self.writes += 1

    def edge(self, level, index):
        ref = self.current.get((level, index))
        return Edge(self.p.zero(level) if ref is None else ref.digest, ref)

    def publish(self):
        if self.current is None:
            raise ValueError('editing state discarded')
        height, capacity = self.height, self.p.d**self.height
        while capacity < self.used:
            height, capacity = height+1, capacity*self.p.d
        marked = [set() for _ in range(height+1)]
        probes = 0
        for index in self.pending:
            node = index
            for level in range(1, height+1):
                node //= self.p.d
                probes += 1
                if node in marked[level]:
                    break
                marked[level].add(node)
        # New parents must also connect the previous root if a sparse write
        # jumps past more than one capacity boundary.
        for level in range(self.height+1, height+1):
            marked[level].add(0)
        touched, visits = len(self.pending), sum(map(len, marked))
        before = self.archive.work['delta_fields']
        leaves = headers = 0
        for index, value in self.pending.items():
            old = self.current.get((0, index))
            if old is None or old.value != value:
                self.current[0, index] = Leaf(value, self.p.leaf(value))
                leaves += 1
        for level in range(1, height+1):
            for node in marked[level]:
                old = self.current.get((level, node))
                if old is None:
                    initial = (Edge(self.p.zero(level-1), None),)*self.p.d
                    version = self.archive.create(initial)
                    previous = initial
                else:
                    version = old.version
                    previous = self.archive.checked(version)['current']
                fields = tuple(self.edge(level-1, node*self.p.d+j) for j in range(self.p.d))
                edits = tuple((j, edge) for j, edge in enumerate(fields) if edge != previous[j])
                self.work['scanned_child_fields'] += self.p.d
                if edits:
                    version = self.archive.replace(version, edits)
                    digest = self.p.branch(level, tuple(e.digest for e in fields))
                    self.current[level, node] = Branch(level, version, digest)
                    headers += 1
        root = self.current.get((height, 0))
        digest = self.p.zero(height) if root is None else root.digest
        snapshot = Snapshot(Pin(self.p.context, height, self.used, self.writes, digest), root)
        self.snapshots.append(snapshot)
        self.batches.append(dict(touched=touched, visits=visits, marking_probes=probes,
                                 changed_leaves=leaves, changed_headers=headers,
                                 changed_fields=self.archive.work['delta_fields']-before,
                                 height_growth=height-self.height, used=self.used, height=height))
        self.work.update(touched_leaves=touched, ancestor_visits=visits,
                         marking_probes=probes, leaf_versions=leaves, branch_versions=headers,
                         publications=1, height_growth=height-self.height)
        self.height = height
        self.pending.clear()
        return snapshot

    def detach(self):
        if self.pending:
            raise ValueError('unpublished input')
        self.current = self.pending = None
        self.archive.detach()

    def prove(self, snapshot, index, work=None):
        pin, ref, p = snapshot.pin, snapshot.advice, self.p
        if pin.context != p.context or not natural(index, p.d**pin.height):
            raise ValueError('invalid original-root request')
        bodies = []
        for level in range(pin.height, 0, -1):
            if ref is None:
                fields = (Edge(p.zero(level-1), None),)*p.d
            elif type(ref) is Branch and ref.level == level:
                fields = self.archive.read(ref.version, work)
            else:
                raise ValueError('invalid historical child advice')
            bodies.append(tuple(e.digest for e in fields))
            ref = fields[(index//(p.d**(level-1))) % p.d].target
        if ref is not None and type(ref) is not Leaf:
            raise ValueError('invalid historical leaf advice')
        return Proof(tuple(bodies), None if ref is None else ref.value)


def verify(profile, pin, index, proof):
    """Return (accepted, value); absence is an accepted None value."""
    p = profile
    try:
        if (type(pin) is not Pin or pin.context != p.context or
                not natural(pin.height, p.max_height+1) or
                not natural(pin.used, p.d**pin.height+1) or
                not natural(pin.writes, p.limit) or
                type(pin.digest) is not bytes or len(pin.digest) != p.digest_bytes or
                not natural(index, p.d**pin.height) or type(proof) is not Proof or
                type(proof.branches) is not tuple or len(proof.branches) != pin.height or
                (proof.value is not None and not natural(proof.value, p.limit))):
            return False, None
        expected = pin.digest
        for level, children in zip(range(pin.height, 0, -1), proof.branches):
            if type(children) is not tuple or p.branch(level, children) != expected:
                return False, None
            expected = children[(index//(p.d**(level-1))) % p.d]
        return (True, proof.value) if p.leaf(proof.value) == expected else (False, None)
    except (ValueError, TypeError, OverflowError):
        return False, None
