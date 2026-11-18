"""Original-root reads backed by an independently replayed and signed copying directory."""

from dataclasses import dataclass

from balance_radix import Head, wrapped_digest
from copying_position_directory import Directory, Layout
from ct_balance_log import Posting, State, check_original, opening_evidence, posting_answer, route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import bound_leaf, key_bytes
from hash_replay_batch import digest
from packed_digit_runs import require
from rfc_belt_view import BeltDirectory
from rfc_typed_belt import MAX_COUNT, Stream, TypedBelt
from vindex_history import window


@dataclass(frozen=True, slots=True)
class Context:
    issuer: bytes
    mapper: bytes
    bits: int

    def statement(self, state):
        require(digest(self.issuer) and digest(self.mapper) and type(self.bits) is int
                and 1 <= self.bits <= 8 and type(state) is State,"invalid replay profile")
        return b"CPAUDIT1" + self.issuer + self.mapper + bytes([self.bits]) + state.encode()


class Archive:
    def __init__(self, context, project):
        self.context = context
        self.project = project
        self.directory = Directory(Layout(256,context.bits))
        self.belt = TypedBelt(Stream.RAW)
        self.raw = BeltDirectory(self.belt)
        self.postings = {}
        self.records, self.hashes = [], []
        context.statement(self.state)

    @property
    def state(self):
        return State(len(self.records),self.belt.root,wrapped_digest(self.directory.root))

    def append(self, raw):
        require(type(raw) is bytes and len(self.records)<MAX_COUNT,"invalid source record")
        (labels,) = self.project([raw])
        labels = tuple(labels)
        require(all(key_bytes(key) for key in labels),"invalid projected key")
        ordinal = len(self.records)
        h = TreeHash.leaf(raw)
        self.records.append(raw)
        self.hashes.append(h)
        self.belt.append_leaf(h)
        for key in sorted(set(labels)):
            if key not in self.postings:
                self.postings[key] = Posting()
            posting = self.postings[key]
            posting.belt.append_leaf(bound_leaf(ordinal,h))
            posting.positions.append(ordinal)
            self.directory.put(route(key),Head(ordinal+1,len(posting.positions),posting.belt.root))

    def evidence(self, pin, key, low, high, latest):
        return opening_evidence(self,pin,key,low,high,latest)

    def approve(self, claimed, original, scheme, signing_key):
        # The caller has verified this original checkpoint with the pinned issuer policy.
        state = self.state
        require(claimed == state and self.raw.at(state.size).root == original,
                "independent raw replay disagrees with checkpoint or directory")
        return scheme.sign(signing_key,self.context.statement(state))


def read(context, state, scheme, trusted_auditor, signature, pin, original, key, low, high, latest, evidence):
    require(scheme.verify(trusted_auditor,context.statement(state),signature),
            "invalid replay auditor signature")
    window(0,pin,low,high,latest)
    check_original(state,pin,original,high,evidence)
    require(evidence.swept_root is None and wrapped_digest(state.mapping[:32]) == state.mapping,
            "invalid replay directory state")
    head = Layout(256,context.bits).open(state.mapping[:32],route(key),evidence.tables)
    return posting_answer(state,head,low,high,latest,evidence)
