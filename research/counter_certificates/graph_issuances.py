"""Certify the original graph root at every issued cut while retaining a single latest source cover."""

from dataclasses import dataclass
from struct import pack

from causal_graph_cells import Cut
from causal_graph_log import checkpoint, genesis
from causal_graph_receipt import Certificate, profile_wire
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from monotone_graph import Reader, field
from packed_digit_runs import require
from rfc_catalog_query import verify_inclusion
from vindex_history import digest, uint


def record(p, index, native_root, cut):
    require(uint(index) and digest(native_root) and isinstance(cut, Cut), 'incorrect original graph issuance')
    return TreeHash.leaf(b'GIissue1'+p.scope+pack('>Q', index)+native_root+cut.wire())


@dataclass(frozen=True)
class State:
    index: int
    root: bytes
    cut: Cut
    history: bytes

    def wire(self):
        return pack('>Q', self.index)+self.root+self.cut.wire()+self.history

    @classmethod
    def parse(cls, r):
        return cls(r.number(8), r.take(32), Cut.parse(r.take(153)), r.take(32))


def start(p):
    return State(0, genesis(p).root, p.genesis, TreeHash.empty)


def segment(p, trust, initial, peaks, steps, final, *, sealed=False):
    graph, source, mode = trust.parts
    require(steps and initial.index+len(steps) == final.index and len(peaks) == initial.index.bit_count(),
            'different original issuance interval')
    ids = bytes.fromhex(graph)+bytes.fromhex(source)
    pieces = [b'GIsrc002' if sealed else b'GIsrc001', bytes([mode]), profile_wire(p, trust.origin.encode(), trust.raw_image), ids,
              pack('>Q', initial.index), initial.root, initial.cut.wire(), *peaks, pack('>I', len(steps))]
    for root, opening in steps:
        pieces.extend((root, field(opening)))
    tag = b'GIclaim2' if sealed else b'GIclaim1'
    claim = tag+bytes([mode, p.bits])+p.scope+ids+initial.wire()+final.wire()
    return b''.join(pieces), claim


def verify_segment(p, trust, image, receipt, host, *, sealed=False):
    graph, source, mode = trust.parts
    r = Reader(verified_journal(host, image, receipt))
    tag = b'GIclaim2' if sealed else b'GIclaim1'
    require(r.take(8) == tag and r.number(1) == mode and r.number(1) == p.bits and r.take(32) == p.scope
            and r.take(32) == bytes.fromhex(graph) and r.take(32) == bytes.fromhex(source),
            'unapproved original graph and source relation')
    a, b = State.parse(r), State.parse(r)
    r.done()
    require(a.index < b.index < p.stride, 'empty original issuance interval')
    return a, b


def checked_source(trust, image, receipts, host, signed, sumdb=None, *, sealed=False):
    def checked(p, proof):
        return verify_segment(p, trust, image, proof, host, sealed=sealed)
    return checked_cover(trust, receipts, checked, signed, sumdb)


def checked_cover(trust, receipts, checked, signed, sumdb=None):
    p = trust.rules()
    current = start(p)
    require(receipts, 'missing original source cover')
    for proof in receipts:
        a, b = checked(p, proof)
        require(a == current, 'nonconsecutive original graph or issuance history')
        current = b
    n, root = signed_link(trust.origin, signed, current.cut, sumdb)
    return p, current, n, root


def at(source, index, native_root, cut_wire, path, *, issued=None):
    p, newest, n, root = source
    require(uint(index) and index <= newest.index, 'unknown original source issuance')
    cut = Cut.parse(cut_wire)
    if index == 0:
        initial = start(p)
        require(native_root == initial.root and cut == initial.cut and not path, 'different original genesis')
    else:
        verify_inclusion(newest.index, index-1, record(p, index, native_root, cut), newest.history, tuple(path))
    require(issued is None or checkpoint(p, index, cut) == issued, 'different requested original issuance')
    return p, Certificate(p.scope, native_root, index, cut), n, root
