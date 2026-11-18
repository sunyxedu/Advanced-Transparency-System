"""Public one-record transitions for a CT root and an authenticated per-key posting index."""

import struct
from dataclasses import dataclass
from hashlib import sha256

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_argument import CatalogHash, MAX_RECORDS, Row, Statement, digest32, projected_keys
from rfc_catalog_query import (Opening, Query, consistency_path, open_catalog, verify_consistency,
                               verify_opening)

EMPTY_MAP = sha256(b'\x17').digest()
PROFILE = b'RFC9162-u32-TLV/crit-bit-postings/v1\x00'


@dataclass(frozen=True)
class State:
    end: int
    raw: bytes
    mapping: bytes

    def digest(self):
        require(type(self.end) is int and 0 <= self.end <= MAX_RECORDS
                and digest32(self.raw) and digest32(self.mapping), 'source state')
        return sha256(PROFILE + struct.pack('>I', self.end) + self.raw + self.mapping).digest()


GENESIS = State(0, TreeHash.empty, EMPTY_MAP)


@dataclass(frozen=True)
class Entry:
    key: int
    count: int
    root: bytes

    def digest(self):
        require(type(self.key) is int and 0 <= self.key < 1 << 32
                and type(self.count) is int and 0 < self.count <= MAX_RECORDS
                and digest32(self.root), 'posting entry')
        return sha256(b'\x15' + struct.pack('>II', self.key, self.count) + self.root).digest()


def right(key, bit):
    return (key >> (31-bit)) & 1


def branch_hash(bit, left, right_digest):
    return sha256(b'\x16' + bytes([bit]) + left + right_digest).digest()


def join_path(key, root, path):
    for bit, sibling in reversed(path):
        root = branch_hash(bit, sibling, root) if right(key, bit) else branch_hash(bit, root, sibling)
    return root


@dataclass(frozen=True)
class MapPath:
    entry: Entry | None
    path: tuple

    def open(self, key, expected):
        require(type(self.path) is tuple and len(self.path) <= 32, 'map path')
        if self.entry is None:
            require(not self.path and expected == EMPTY_MAP, 'empty map')
            return None
        require(type(self.entry) is Entry, 'map terminal')
        root = self.entry.digest()
        last = -1
        for item in self.path:
            require(type(item) is tuple and len(item) == 2, 'map edge')
            bit, sibling = item
            require(type(bit) is int and last < bit < 32 and digest32(sibling)
                    and right(key, bit) == right(self.entry.key, bit), 'map routing')
            last = bit
        require(join_path(key, root, self.path) == expected, 'map commitment')
        return self.entry if self.entry.key == key else None

    def inserted_root(self, entry):
        """After open(), insert/update this key, splitting at the first unequal bit."""
        root = entry.digest()
        if self.entry is None or self.entry.key == entry.key:
            return join_path(entry.key, root, self.path)
        bit = 32 - (self.entry.key ^ entry.key).bit_length()
        i = next((i for i, p in enumerate(self.path) if p[0] >= bit), len(self.path))
        old = join_path(self.entry.key, self.entry.digest(), self.path[i:])
        root = branch_hash(bit, old, root) if right(entry.key, bit) else branch_hash(bit, root, old)
        return join_path(entry.key, root, self.path[:i])


@dataclass(frozen=True)
class Branch:
    bit: int
    left: object
    right: object
    digest: bytes


def node_hash(node):
    return node.digest if type(node) is Branch else node.digest()


def branch(bit, left, right_node):
    return Branch(bit, left, right_node, branch_hash(bit, node_hash(left), node_hash(right_node)))


def locate(root, key):
    nodes, path = [], []
    while type(root) is Branch:
        nodes.append(root)
        go_right = right(key, root.bit)
        sibling = root.left if go_right else root.right
        path.append((root.bit, node_hash(sibling)))
        root = root.right if go_right else root.left
    return MapPath(root, tuple(path)), nodes


def replace_entry(old, nodes, entry):
    keep = len(nodes)
    child = entry
    if old is not None and old.key != entry.key:
        bit = 32 - (old.key ^ entry.key).bit_length()
        keep = next((i for i, node in enumerate(nodes) if node.bit >= bit), len(nodes))
        sibling = nodes[keep] if keep < len(nodes) else old
        child = branch(bit, sibling, child) if right(entry.key, bit) else branch(bit, child, sibling)
    for node in reversed(nodes[:keep]):
        child = (branch(node.bit, node.left, child) if right(entry.key, node.bit)
                 else branch(node.bit, child, node.right))
    return child


def frontier(tree):
    return tuple(value for value in tree.peaks if value is not None)


def fold(domain, peaks):
    result = None
    for peak in peaks:
        result = peak if result is None else domain.join(peak, result)
    return domain.empty if result is None else result


def appended(domain, count, before, peaks, leaf):
    require(type(peaks) is tuple and len(peaks) == count.bit_count()
            and all(map(digest32, peaks)) and fold(domain, peaks) == before, 'old Merkle frontier')
    carries = (count ^ (count+1)).bit_length()-1
    for peak in peaks[:carries]:
        leaf = domain.join(peak, leaf)
    return fold(domain, (leaf, *peaks[carries:]))


@dataclass(frozen=True)
class Step:
    raw_peaks: tuple
    updates: tuple


def verify_step(state, raw, step):
    require(type(state) is State and type(step) is Step and state.end < MAX_RECORDS, 'source step')
    state.digest()
    keys = sorted(set(projected_keys(raw)))
    require(type(step.updates) is tuple and len(step.updates) == len(keys), 'projection count')
    leaf = TreeHash.leaf(raw)
    raw_root = appended(TreeHash, state.end, state.raw, step.raw_peaks, leaf)
    root = state.mapping
    for key, update in zip(keys, step.updates):
        require(type(update) is tuple and len(update) == 2 and type(update[0]) is MapPath, 'key update')
        path, peaks = update
        old = path.open(key, root)
        count, previous = (old.count, old.root) if old else (0, CatalogHash.empty)
        require(count <= state.end, 'old posting count')
        row = CatalogHash.leaf(Row(key, state.end, leaf))
        next_root = appended(CatalogHash, count, previous, peaks, row)
        root = path.inserted_root(Entry(key, count+1, next_root))
    return State(state.end+1, raw_root, root)


@dataclass(frozen=True)
class Read:
    consistency: tuple
    path: MapPath
    opening: Opening | None


def verify_read(state, pin, original_root, query, evidence):
    """The caller authenticates the state digest and the original RFC checkpoint separately."""
    require(type(state) is State and type(query) is Query and type(evidence) is Read
            and type(evidence.path) is MapPath, 'state read')
    state.digest()
    query.validate(pin)
    verify_consistency(pin, state.end, original_root, state.raw, evidence.consistency)
    entry = evidence.path.open(query.key, state.mapping)
    if entry is None:
        require(evidence.opening is None, 'unexpected absent-key posting list')
        return ()
    require(entry.count <= state.end, 'posting count outside source')
    claim = Statement(state.end, entry.count, state.raw, entry.root)
    return verify_opening(claim, query, evidence.opening)


@dataclass
class PostingView:
    statement: Statement
    records: list
    rows: list
    tree: Directory


class PostingIndex:
    def __init__(self):
        self.raw = Directory(TreeHash, True)
        self.records = []
        self.postings = {}
        self.map = None
        self.state = GENESIS

    def append(self, record):
        require(self.state.end < MAX_RECORDS, 'guest capacity')
        keys = sorted(set(projected_keys(record)))
        n, leaf = self.state.end, TreeHash.leaf(record)
        node, changes, updates = self.map, [], []
        for key in keys:
            path, nodes = locate(node, key)
            rows, tree = self.postings[key] if key in self.postings else ([], Directory(CatalogHash, True))
            peaks = frontier(tree)
            row = Row(key, n, leaf)
            hashed = CatalogHash.leaf(row)
            root = appended(CatalogHash, len(rows), tree.root(), peaks, hashed)
            node = replace_entry(path.entry, nodes, Entry(key, len(rows)+1, root))
            updates.append((path, peaks))
            changes.append((key, row, hashed, rows, tree))
        step = Step(frontier(self.raw), tuple(updates))
        after = verify_step(self.state, record, step)
        require(after.mapping == (node_hash(node) if node is not None else EMPTY_MAP), 'writer map mismatch')
        for key, row, hashed, rows, tree in changes:
            rows.append(row)
            tree.append_leaf(hashed)
            self.postings[key] = (rows, tree)
        self.raw.append_leaf(leaf)
        self.records.append(record)
        self.map, self.state = node, after
        return step

    def read(self, pin, query):
        require(type(pin) is int and 0 <= pin <= self.state.end and type(query) is Query,
                'unavailable source cut')
        query.validate(pin)
        path, _ = locate(self.map, query.key)
        opening = None
        if path.entry is not None and path.entry.key == query.key:
            rows, tree = self.postings[query.key]
            claim = Statement(self.state.end, len(rows), self.state.raw, path.entry.root)
            opening = open_catalog(PostingView(claim, self.records, rows, tree), query)
        return Read(consistency_path(self.raw.at(self.state.end), pin), path, opening)
