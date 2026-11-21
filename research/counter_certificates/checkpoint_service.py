"""Verify original checkpoints, exact byte results and source-certified directory states."""

from dataclasses import dataclass
from struct import pack

import checkpoint_manifest as manifest
import checkpoint_routing as routed
import checkpoint_shared_cut as shared
import checkpoint_wire as wire
import balanced_history as balanced
import balanced_history_wire
import repeat_directory_wire
import source_refinement
from checkpoint_buffer import compact_ref
from ct_balance_log import route
from ct_certified_service import OriginalRange, replay
from ct_cold_disclosure import TreeHash, visit
from ct_semantic_index import key_bytes, verified_journal
import nested_binary_control as binary
import terminal_bucket_log as buckets
from nested_routing import NIL
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion
import rfc_source_batch
from single_posting_merkle import EMPTY as BINARY_EMPTY
from vindex_history import digest, window


@dataclass(frozen=True, slots=True)
class State:
    size: int
    raw: bytes
    mapping: bytes

    def encode(self):
        require(type(self.size) is int and 0 <= self.size < 1 << 64 and digest(self.raw) and digest(self.mapping),
                "invalid endpoint state")
        return pack(">Q",self.size)+self.raw+self.mapping

    @classmethod
    def decode(cls, data):
        require(type(data) is bytes and len(data) == 72, "invalid endpoint state length")
        v = cls(int.from_bytes(data[:8],"big"), data[8:40], data[40:])
        v.encode()
        return v


def genesis(mode):
    require(mode in (1, 2, 3, 4, 5, 6, 7, 9), "unknown endpoint service")
    return State(0, TreeHash.empty, balanced.EMPTY if mode in (7,9) else BINARY_EMPTY if mode in (2,4) else NIL)


def profile():
    return routed.Profile(256, 2, 4, 40)


def statement(policy, mode, before, after):
    return b"CPSTEP01"+policy+bytes([mode])+before.encode()+after.encode()


def refined_source_prefix(tape, m, rows, stride):
    require(type(stride) is int and 1 <= stride < 1 << 32, "invalid source stride")
    packets, openings = source_refinement.open_packets(m.base, m.count, stride, rows)
    tape[:8] = b"CPWIT002"
    tape.extend(pack(">I", stride))
    for left, right in openings:
        tape.extend(compact_ref(left)+compact_ref(right))
    return packets


def verified_steps(host, image, receipts, policy, mode):
    state = genesis(mode)
    for receipt in receipts:
        data = verified_journal(host,image,receipt)
        require(len(data) == 185 and data[:41] == b"CPSTEP01"+policy+bytes([mode])
                and data[41:113] == state.encode(), "unlinked source-certified step")
        new = State.decode(data[113:])
        require(new.size > state.size, "empty source step")
        state = new
    return state


def verified_aggregate(host, image, receipt, policy, mode):
    genesis(mode)
    data = verified_journal(host,image,receipt)
    require(len(data) == 113 and data[:41] == b"CPROOT01"+policy+bytes([mode]), "wrong endpoint aggregate")
    return State.decode(data[41:])


@dataclass(frozen=True, slots=True)
class Evidence:
    consistency: tuple
    index: object
    payloads: tuple


def indexed(p, mode, state, key, low, high, latest, proof):
    k = route(key)
    if mode in (7,9):
        return balanced.read(p,state.mapping,k,low,high,latest,proof)
    if mode in (1, 3):
        return routed.read(p,state.mapping,k,low,high,latest,proof)
    if mode in (5,6):
        return buckets.read(p,state.mapping,k,low,high,latest,proof)
    require(mode in (2, 4), "unknown directory")
    return binary.read(state.mapping,k,low,high,latest,proof)


def read(p, mode, state, pin, original, key, low, high, latest, evidence):
    window(0,pin,low,high,latest)
    require(type(state) is State and key_bytes(key) and pin <= state.size and type(evidence) is Evidence
            and type(evidence.payloads) is tuple, "invalid exact-history query")
    verify_consistency(pin,state.size,original,state.raw,evidence.consistency)
    rows = indexed(p,mode,state,key,low,high,latest,evidence.index)
    require(len(rows) == len(evidence.payloads), "wrong number of original rows")
    result = []
    for (i,h),raw in zip(rows,evidence.payloads,strict=True):
        require(type(raw) is bytes and TreeHash.leaf(raw) == h, "unbound original record")
        result.append((i,raw))
    return tuple(result)


def read_position(pin, original, index, record, path):
    require(type(pin) is int and type(index) is int and 0 <= index < pin and digest(original)
            and type(record) is bytes and type(path) is tuple and all(map(digest,path)), "invalid original inclusion")
    verify_inclusion(pin,index,TreeHash.leaf(record),original,path)
    return record


class Archive:
    def __init__(self, mode, policy, rng=None, *, raw_view=None, start=0):
        if mode==9:
            self.p=repeat_directory_wire.profile()
        elif mode==7:
            self.p=balanced.Profile()
        else:
            self.p=buckets.Profile(direct=mode==6,batch=True) if mode in (5,6) else profile()
        self.mode, self.policy = mode, policy
        self.state = genesis(mode)
        if mode in (7,9):
            self.index=balanced.Archive(self.p,rng)
        elif mode == 1:
            self.index = routed.Archive(self.p,rng)
        elif mode == 3:
            self.index = shared.Archive(self.p)
        elif mode in (5,6):
            self.index = buckets.Archive(self.p)
        else:
            self.index = binary.Archive(joint_only=True)
        self.start, self.shared_raw = start, raw_view is not None
        if raw_view is None:
            require(start == 0,"a suffix needs its original raw frontier")
            self.tree, self.records = Directory(TreeHash,True), []
        else:
            self.tree,self.records = raw_view
            stop = self.records.stop if hasattr(self.records,"stop") else len(self.records)
            require(0 <= start <= self.tree.count == stop,"invalid shared original archive")
            self.state = State(start,self.tree.at(start).root,self.state.mapping)

    def prepare(self, raw, labels, source):
        before = self.state
        require(all(type(r) is bytes for r in raw) and before.size+len(raw) < 1 << 64, "invalid raw append")
        leaves = [TreeHash.leaf(r) for r in raw]
        m, rows = manifest.from_leaves(self.policy,before.size,leaves,labels)
        if self.shared_raw:
            require(tuple(self.records[before.size:before.size+len(raw)]) == tuple(raw),"different shared raw bytes")
            return self.ingest(m,rows,source)
        return self._advance(m,rows,source,raw,leaves)

    def ingest(self, m, rows, source, *, stride=None):
        """Reuse authenticated subtree and history openings with an existing original-record store."""
        require(self.shared_raw, "manifest-only ingestion needs the original archive for detached reads")
        return self._advance(m,rows,source,None,None,stride)

    def _advance(self, m, rows, source, raw, leaves, stride=None):
        before = self.state
        require(type(m) is manifest.Manifest and m.policy == self.policy and m.base == before.size
                and before.size+m.count < 1 << 64 and m.statement() == source
                and tuple((k,n.ref) for k,n in rows) == m.rows, "invalid manifest or history handles")
        peaks = manifest.starting_peaks(self.tree,before.size)
        end = before.size+m.count
        new_raw = rfc_source_batch.append(before.size,before.raw,peaks,m.count,
                                           rfc_source_batch.phase(before.size,m.count),m.roots)
        if self.shared_raw:
            require(end <= self.tree.count and self.tree.at(end).root == new_raw,"source does not extend the shared original")
        tape = wire.prefix(self.mode,before,m,peaks,source)
        if stride is None:
            root=self._directory_packet(tape,rows)
        else:
            root=before.mapping
            for packet in refined_source_prefix(tape,m,rows,stride):
                if packet:
                    root=self._directory_packet(tape,packet)
        if not self.shared_raw:
            for leaf in leaves:
                self.tree.append_leaf(leaf)
            require(new_raw == self.tree.root(), "original RFC frontier mismatch")
            self.records.extend(raw)
        self.state = State(end,new_raw,root)
        return bytes(tape), statement(self.policy,self.mode,before,self.state)

    def _directory_packet(self,tape,rows):
        if self.mode in (7,9):
            codec=repeat_directory_wire if self.mode==9 else balanced_history_wire
            codec.step(tape,self.p,self.index.add(rows))
            return self.index.root
        elif self.mode == 1:
            for i in range(0,len(rows),self.p.layout.capacity):
                wire.endpoint(tape,self.index.add(rows[i:i+self.p.layout.capacity]))
            return self.index.root
        elif self.mode == 3:
            wire.shared_endpoint(tape,rows,self.index.add(rows))
            return self.index.root
        elif self.mode in (5,6):
            wire.terminal_buckets(tape,self.p,rows,self.index.add(rows))
            return self.index.root
        else:
            _, cut, updates = self.index.add(rows,referenced_cut=self.mode == 4)
            encoder = wire.shared_joint if self.mode == 4 else wire.joint
            encoder(tape,cut,updates)
            return self.index.joint.root

    def evidence(self, pin, key, low, high, latest):
        window(0,pin,low,high,latest)
        require(self.start <= low and pin <= self.state.size, "query outside the certified directory interval")
        proof = self.index.open(route(key),low,high,latest)
        rows = indexed(self.p,self.mode,self.state,key,low,high,latest,proof)
        return Evidence(consistency_path(self.tree.at(self.state.size),pin),proof,tuple(self.records[i] for i,_ in rows))

    def position(self, pin, index):
        cut = self.tree.at(pin)
        path = inclusion_path(cut,index)
        return self.records[index], path

    def extension(self, old, new):
        return consistency_path(self.tree.at(new),old)


@dataclass(frozen=True, slots=True)
class Later:
    consistency: tuple
    covered: Evidence | None
    tail: OriginalRange | None


def while_proving(archive, tree, records, labels, pin, key, low, high, latest):
    window(0,pin,low,high,latest)
    m = archive.state.size
    if pin <= m:
        return archive.evidence(pin,key,low,high,latest)
    cut, first = tree.at(pin), max(m,low)
    tail, covered, later_hit = None, None, False
    if first < high:
        hidden = []
        visit(pin,[(first,high)],lambda i,n:hidden.append(cut.subroot(i,n)),lambda _:None,lambda *_:None)
        tail = OriginalRange(first,tuple(records[first:high]),tuple(hidden))
        later_hit = any(key in labels[i] for i in range(first,high))
    if low < min(high,m) and not (latest and later_hit):
        covered = archive.evidence(m,key,low,min(high,m),latest)
    return Later(consistency_path(cut,m),covered,tail)


def read_available(p, mode, state, pin, original, key, low, high, latest, proof, project):
    if pin <= state.size:
        return read(p,mode,state,pin,original,key,low,high,latest,proof)
    window(0,pin,low,high,latest)
    require(key_bytes(key) and type(proof) is Later, "invalid not-yet-certified query")
    verify_consistency(state.size,pin,state.raw,original,proof.consistency)
    first, end = max(low,state.size), min(high,state.size)
    tail = ()
    if first < high:
        tail = replay(pin,original,key,first,high,proof.tail,project)
    else:
        require(proof.tail is None, "unused original tail")
    covered = ()
    if low < end and not (latest and tail):
        covered = read(p,mode,state,state.size,state.raw,key,low,end,latest,proof.covered)
    else:
        require(proof.covered is None, "unused already-covered range")
    found = covered+tail
    return found[-1:] if latest else found
