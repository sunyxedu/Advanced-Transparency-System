"""One-record state relation and original-checkpoint queries for typed chronological belts."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_argument import CatalogHash, MAX_RECORDS, Row, Statement, digest32, projected_keys
from rfc_catalog_query import Opening, Query, consistency_path, open_catalog, verify_consistency, verify_opening
from rfc_posting_state import EMPTY_MAP, Entry, MapPath, PostingView, locate, node_hash, replace_entry
from rfc_typed_belt import Bridge, Increment, Stream, TypedBelt, commitment, original_root, verify_increment


@dataclass(frozen=True)
class State:
    end: int
    raw: bytes
    mapping: bytes

    def digest(self):
        require(type(self.end) is int and 0 <= self.end <= MAX_RECORDS
                and digest32(self.raw) and digest32(self.mapping), 'typed source state')
        return sha256(b'\x2d' + pack('>I', self.end) + self.raw + self.mapping).digest()


GENESIS = State(0, commitment(Stream.RAW, None), EMPTY_MAP)


@dataclass(frozen=True)
class Step:
    raw: Increment
    updates: tuple


def verify_step(before, raw, step):
    require(type(before) is State and type(step) is Step and before.end < MAX_RECORDS, 'typed step')
    before.digest()
    keys = sorted(set(projected_keys(raw)))
    require(type(step.updates) is tuple and len(step.updates) == len(keys), 'derived key count')
    leaf = TreeHash.leaf(raw)
    raw_root = verify_increment(Stream.RAW, before.end, before.raw, leaf, step.raw)
    mapping = before.mapping
    for key, update in zip(keys, step.updates):
        require(type(update) is tuple and len(update) == 2 and type(update[0]) is MapPath, 'posting update')
        path, increment = update
        old = path.open(key, mapping)
        count, root = (old.count, old.root) if old else (0, commitment(Stream.POSTING, None))
        require(count <= before.end, 'posting count exceeds raw size')
        row = CatalogHash.leaf(Row(key, before.end, leaf))
        updated = verify_increment(Stream.POSTING, count, root, row, increment)
        mapping = path.inserted_root(Entry(key, count+1, updated))
    return State(before.end+1, raw_root, mapping)


@dataclass(frozen=True)
class Evidence:
    raw: Bridge
    consistency: tuple
    path: MapPath
    posting: Bridge | None
    opening: Opening | None


def verify_query(state, pin, original, query, proof):
    require(type(state) is State and type(pin) is int and 0 <= pin <= state.end and type(query) is Query
            and type(proof) is Evidence and type(proof.path) is MapPath, 'keyed belt query')
    state.digest()
    query.validate(pin)
    raw = original_root(Stream.RAW, state.end, state.raw, proof.raw)
    verify_consistency(pin, state.end, original, raw, proof.consistency)
    entry = proof.path.open(query.key, state.mapping)
    if entry is None:
        require(proof.posting is None and proof.opening is None, 'unexpected absent-key evidence')
        return ()
    require(entry.count <= state.end, 'posting count')
    posting_root = original_root(Stream.POSTING, entry.count, entry.root, proof.posting)
    return verify_opening(Statement(state.end, entry.count, raw, posting_root), query, proof.opening)


class PostingList:
    def __init__(self):
        self.belt = TypedBelt(Stream.POSTING)
        self.tree = Directory(CatalogHash, True)
        self.rows = []


class BeltIndex:
    """In-memory single writer. Proof generation takes a detached (state, raw, step) afterwards."""

    def __init__(self):
        self.raw = Directory(TreeHash, True)
        self.belt = TypedBelt(Stream.RAW)
        self.records = []
        self.postings = {}
        self.map = None
        self.state = GENESIS

    def append(self, record):
        n = self.state.end
        require(n < MAX_RECORDS, 'source capacity')
        keys = sorted(set(projected_keys(record)))
        leaf = TreeHash.leaf(record)
        raw = self.belt.append_leaf(leaf)
        updates, node = [], self.map
        for key in keys:
            path, nodes = locate(node, key)
            if key not in self.postings:
                self.postings[key] = PostingList()
            posting = self.postings[key]
            row = Row(key, n, leaf)
            hashed = CatalogHash.leaf(row)
            update = posting.belt.append_leaf(hashed)
            posting.rows.append(row)
            posting.tree.append_leaf(hashed)
            entry = Entry(key, len(posting.rows), posting.belt.root)
            node = replace_entry(path.entry, nodes, entry)
            updates.append((path, update))
        self.raw.append_leaf(leaf)
        self.records.append(record)
        self.map = node
        self.state = State(n+1, self.belt.root, node_hash(node) if node is not None else EMPTY_MAP)
        return Step(raw, tuple(updates))

    def read(self, pin, query):
        require(type(pin) is int and 0 <= pin <= self.state.end and type(query) is Query, 'original cut')
        query.validate(pin)
        path, _ = locate(self.map, query.key)
        bridge, opening = None, None
        raw = self.raw.at(self.state.end)
        if path.entry is not None and path.entry.key == query.key:
            posting = self.postings[query.key]
            bridge = posting.belt.bridge()
            claim = Statement(self.state.end, len(posting.rows), raw.root, posting.tree.root())
            opening = open_catalog(PostingView(claim, self.records, posting.rows, posting.tree), query)
        return Evidence(self.belt.bridge(), consistency_path(raw, pin), path, bridge, opening)
