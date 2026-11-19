"""Original CT checkpoints and historical raw payloads with a balance-radix index."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from balance_radix import BalanceRadix, Head, wrapped_digest
from balance_radix_archive import Directory
from compact_balance_radix import Directory as CompactDirectory, Layout as CompactLayout
from hash_replay_batch import EMPTY as EMPTY_REPLAY
from hash_replay_directory import Directory as ReplayDirectory, Layout as ReplayLayout
from ct_cold_disclosure import TreeHash
from ct_semantic_epoch import put32
from ct_semantic_index import (
    MAPPER, PayloadProof, SourceIndex, bound_leaf, direct_opening, key_bytes,
    read_payload_rows, verified_journal,
)
from packed_digit_runs import require
from rfc_belt_view import BeltDirectory
from rfc_catalog_query import consistency_path, verify_consistency
from rfc_typed_belt import MAX_COUNT, Stream, TypedBelt, commitment, original_root
from single_posting_merkle import Directory as MerkleDirectory, EMPTY as MERKLE_EMPTY, Path as MerklePath
from swept_balance_archive import Directory as SweptDirectory
from swept_balance_radix import Layout as SweptLayout
from vindex_history import digest, uint, window


def route(key):
    require(key_bytes(key), "invalid canonical VIndex key")
    return int.from_bytes(sha256(b"BRROUT01" + key).digest(), "big")


def profile(bits, compact, swept=False, replay=False, merkle=False, packet=False, greedy=False, block_root=False):
    flags = (compact,swept,replay,merkle,packet)
    require(type(bits) is int and 1 <= bits <= 8 and all(type(v) is bool for v in flags)
            and sum(flags) <= 1 and type(greedy) is bool and (not greedy or packet)
            and type(block_root) is bool and (not block_root or greedy),"invalid directory profile")
    if merkle:
        require(bits == 1,"the conventional Patricia comparator uses binary digits")
        return b"\x21"
    if packet:
        return bytes([(0x50 if block_root else 0x30 if greedy else 0x10)|bits])
    return bytes([bits | (0xc0 if replay else 0x80 if compact else 0x40 if swept else 0)])


def closing_bytes(closing):
    tape = bytearray()
    put32(tape,len(closing.union))
    for slot,value in closing.union:
        tape.extend(pack(">I",slot)+value)
    for event in closing.events:
        tape.extend(pack(">I",event.slot)+event.old+event.new)
    for rank in closing.ranks:
        put32(tape,rank)
    return tape


@dataclass(frozen=True, slots=True)
class State:
    size: int
    raw: bytes
    mapping: bytes

    def encode(self):
        require(type(self.size) is int and 0 <= self.size <= MAX_COUNT and digest(self.raw)
                and type(self.mapping) is bytes and len(self.mapping) == 128, "invalid balance state")
        return pack(">Q", self.size) + self.raw + self.mapping

    @classmethod
    def decode(cls, data):
        require(type(data) is bytes and len(data) == 168, "invalid balance state length")
        state = cls(int.from_bytes(data[:8], "big"), data[8:40], data[40:])
        state.encode()
        return state


GENESIS = State(0, commitment(Stream.RAW, None), bytes(128))


def increment_bytes(increment):
    pieces = increment.prior
    return (bytes([len(pieces)]) + b"".join(item.encoding() for item in pieces)
            + increment.old_program + increment.new_program)


class Posting:
    def __init__(self):
        self.positions = []
        self.belt = TypedBelt(Stream.PAYLOAD)
        self.tree = BeltDirectory(self.belt)


@dataclass(frozen=True, slots=True)
class Evidence:
    raw: object
    consistency: tuple
    tables: tuple
    posting: object
    payload: PayloadProof
    swept_root: object = None


class SourceArchive:
    def __init__(self, policy):
        require(digest(policy), "invalid balance mapper")
        self.policy = policy
        self.belt = TypedBelt(Stream.RAW)
        self.raw = BeltDirectory(self.belt)
        self.postings = {}
        self.records = []
        self.hashes = []
        self.state = GENESIS

    def source_batch(self, records, labels, source):
        """Bind the raw block and the official mapper's per-key positions to this source journal."""
        records = tuple(records)
        labels = tuple(tuple(keys) for keys in labels)
        require(len(records) == len(labels) and 0 < len(records) <= 1 << 20 and
                self.state.size + len(records) <= MAX_COUNT, "invalid batch length")
        require(all(type(raw) is bytes for raw in records) and
                all(key_bytes(key) for keys in labels for key in keys), "invalid batch content")
        local = SourceIndex(records, labels)
        anchor = local.anchor()
        expected = b"CTVX0001" + self.policy + pack(">Q", anchor.size) + anchor.raw + anchor.native + anchor.payload
        require(expected == source, "batch does not match the supplied source journal")
        before = self.state
        tape = bytearray(b"BRWIT001" + self.code + before.encode() + source)
        tape.extend(b"".join(local.hashes))
        for h in local.hashes:
            tape.extend(increment_bytes(self.belt.append_leaf(h)))
        self.records.extend(records)
        self.hashes.extend(local.hashes)

        keys = sorted(local.positions)
        put32(tape, len(keys))
        for key in keys:
            put32(tape, len(key))
            tape.extend(key)
            positions = local.positions[key]
            put32(tape, len(positions))
            for p in positions:
                put32(tape, p)
        return before,tape,local,keys


class Archive(SourceArchive):
    def __init__(self, bits=8, policy=MAPPER, *, compact=False, swept=False, replay=False, merkle=False):
        self.code = profile(bits, compact, swept, replay,merkle)
        self.compact = compact
        self.swept = swept
        self.replay = replay
        self.merkle = merkle
        if merkle:
            self.layout = None
            self.directory = MerkleDirectory()
        elif replay:
            self.layout = ReplayLayout(256,bits)
            self.directory = ReplayDirectory(self.layout)
        elif swept:
            self.layout = SweptLayout(256,bits)
            self.directory = SweptDirectory(self.layout)
        elif compact:
            self.layout = CompactLayout(256,bits)
            self.directory = CompactDirectory(self.layout)
        else:
            self.layout = BalanceRadix(256,bits)
            self.directory = Directory(self.layout)
        super().__init__(policy)

    def prepare(self, records, labels, source):
        """Build a transition witness. The guest independently verifies the source receipt."""
        before,tape,local,keys = self.source_batch(records,labels,source)
        if self.swept:
            tape.extend(self.layout.encoded(-1,self.directory.root))
        for key in keys:
            if key not in self.postings:
                self.postings[key] = Posting()
            posting = self.postings[key]
            upgrades = bytearray()
            for local_position in local.positions[key]:
                p = before.size + local_position
                inc = posting.belt.append_leaf(bound_leaf(p, self.hashes[p]))
                posting.positions.append(p)
                upgrades.extend(increment_bytes(inc))
            head = Head(posting.positions[-1]+1, len(posting.positions), posting.belt.root)
            closings = ()
            if self.merkle:
                old = self.directory.put(route(key),head)
                tape.extend(old.encode())
            elif self.replay:
                hints,_ = self.directory.put(route(key),head)
                tape.extend(pack(">H",len(hints)))
                for hint in hints:
                    tape.extend(hint.header.encode()+self.layout.routes.encoded(hint.old))
                closings = tuple(h.closing for h in reversed(hints) if h.closing is not None)
            elif self.swept:
                hints,_ = self.directory.put(route(key),head,len(local.positions[key]))
                for level,(old,audit) in enumerate(zip(hints.children,hints.audit)):
                    tape.extend(self.layout.encoded(level,old))
                    tape.extend(self.layout.encoded(level,audit))
            elif self.compact:
                path, _ = self.directory.put(route(key), head)
                tape.extend(pack(">H", len(path)))
                for child in path:
                    tape.extend(self.layout.encoded(child))
            else:
                old = self.directory.put(route(key), head)
                tape.extend(b"\0" if old.head is None else old.head.encode())
                given = [(i, child) for i, child in enumerate(old.interior) if child != self.layout.group.zero]
                put32(tape, len(given))
                for i, child in given:
                    tape.extend(pack(">H", i) + child)
            tape.extend(upgrades)
            for c in closings:
                tape.extend(closing_bytes(c))
        if self.replay or self.merkle:
            empty = MERKLE_EMPTY if self.merkle else EMPTY_REPLAY.seal()
            root = bytes(128) if self.directory.root == empty else wrapped_digest(self.directory.root)
        elif self.swept:
            root = self.layout.seal(self.directory.root)
        elif self.compact:
            root = self.directory.state
        else:
            root = self.directory.root.state
        self.state = State(len(self.records), self.belt.root, root)
        return bytes(tape), before, self.state

    def evidence(self, pin, key, low, high, latest):
        return opening_evidence(self,pin,key,low,high,latest,self.directory.root if self.swept else None)


def opening_evidence(store, pin, key, low, high, latest, sweep_root=None):
    window(0, pin, low, high, latest)
    require(pin <= store.state.size, "future pin")
    tables = store.directory.open(route(key))
    bridge = None
    payload = PayloadProof(None, None, (), ())
    if key in store.postings:
        posting = store.postings[key]
        bridge = posting.belt.bridge()
        positions = posting.positions
        opening, left, right = direct_opening(positions,posting.tree.at(len(positions)).subroot,
                                              low,high,latest)
        opened = positions[left:right]
        records = tuple(store.records[p] for p in opened if low <= p < high)
        boundaries = tuple(store.hashes[p] for p in opened if not low <= p < high)
        payload = PayloadProof(None,opening,records,boundaries)
    return Evidence(store.belt.bridge(),consistency_path(store.raw.at(store.state.size),pin),
                    tables,bridge,payload,sweep_root)


def check_original(state, pin, original, high, evidence):
    require(type(state) is State and type(evidence) is Evidence
            and uint(pin) and pin <= state.size and uint(high) and high <= pin, "invalid pinned read")
    state.encode()
    raw = original_root(Stream.RAW, state.size, state.raw, evidence.raw)
    verify_consistency(pin, state.size, original, raw, evidence.consistency)


def read(state, bits, pin, original, key, low, high, latest, evidence, *, compact=False, swept=False, replay=False, merkle=False):
    """The caller authenticates the state and bits with its configured proof verifier."""
    profile(bits, compact, swept, replay,merkle)
    check_original(state,pin,original,high,evidence)
    if replay or merkle:
        require(evidence.swept_root is None,"unexpected sweep metadata")
        empty = MERKLE_EMPTY if merkle else EMPTY_REPLAY.seal()
        root = empty
        if state.mapping != bytes(128):
            root = state.mapping[:32]
            require(root != empty and wrapped_digest(root) == state.mapping,"bad hash-only state")
        if merkle:
            require(type(evidence.tables) is MerklePath,"invalid Patricia proof type")
            head = evidence.tables.open(root,route(key))
        else:
            head = ReplayLayout(256,bits).open(root,route(key),evidence.tables)
    elif swept:
        layout = SweptLayout(256,bits)
        require(layout.seal(evidence.swept_root) == state.mapping,"unbound swept root")
        head = layout.open(evidence.swept_root,route(key),evidence.tables)
    else:
        require(evidence.swept_root is None,"unexpected sweep metadata")
        layout = (CompactLayout if compact else BalanceRadix)(256,bits)
        head = layout.open(state.mapping, route(key), evidence.tables)
    return posting_answer(state,head,low,high,latest,evidence)


def posting_answer(state, head, low, high, latest, evidence):
    require(type(evidence.payload) is PayloadProof and evidence.payload.key_path is None, "wrong payload format")
    posting = None
    if head is None:
        require(evidence.posting is None, "unexpected absent posting")
    else:
        require(head.last <= state.size, "future posting head")
        posting = original_root(Stream.PAYLOAD, head.count, head.posting, evidence.posting)
    return read_payload_rows(posting, state.size, low, high, latest, evidence.payload)


def verify_chain(host, image, receipts, policy=MAPPER, bits=8, compact=False, swept=False, replay=False,merkle=False,packet=False,greedy=False,block_root=False):
    return verify_chain_profile(host,image,receipts,policy,profile(bits,compact,swept,replay,merkle,packet,greedy,block_root))


def verify_chain_profile(host,image,receipts,policy,code):
    require(digest(policy) and type(code) is bytes and len(code)==1, "invalid trusted directory policy")
    marker = b"BRSTEP01" + policy + code
    state = GENESIS
    for receipt in receipts:
        journal = verified_journal(host, image, receipt)
        require(len(journal) == 377 and journal[:41] == marker, "wrong balance proof profile")
        before, after = State.decode(journal[41:209]), State.decode(journal[209:])
        require(before == state and after.size > before.size, "unlinked balance proof")
        state = after
    return state


def verify_aggregate(host, image, receipt, policy=MAPPER, bits=8, compact=False, swept=False, replay=False,merkle=False,packet=False,greedy=False,block_root=False):
    return verify_aggregate_profile(host,image,receipt,policy,profile(bits,compact,swept,replay,merkle,packet,greedy,block_root))


def verify_aggregate_profile(host,image,receipt,policy,code):
    require(digest(policy), "invalid trusted policy")
    journal = verified_journal(host, image, receipt)
    require(type(code) is bytes and len(code)==1 and len(journal) == 209 and journal[:41] == b"BRROOT01" + policy + code,
            "wrong balance aggregate")
    return State.decode(journal[41:])
