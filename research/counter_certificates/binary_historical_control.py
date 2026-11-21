"""Original-root and current-root controls for a source-certified, ordinary binary posting dictionary."""

from bisect import bisect_right
from copy import copy
from dataclasses import dataclass
from struct import pack, unpack
from types import SimpleNamespace

from causal_graph_receipt import profile_wire
import checkpoint_manifest as manifest
import checkpoint_service as service
import compact_checkpoint_query as compact
import compact_history_read as history
import external_prefix_caps as caps
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from monotone_graph import Reader, field
import nested_postings as postings
import nested_terminal as terminal
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path, verify_inclusion
from vindex_history import uint


@dataclass(frozen=True)
class Endpoint:
    index: int
    state: service.State
    vm: bytes
    history: bytes

    def wire(self):
        return pack('>Q', self.index)+self.state.encode()+self.vm+self.history

    @classmethod
    def parse(cls, r):
        return cls(r.number(8), service.State.decode(r.take(72)), r.take(32), r.take(32))


def genesis(p):
    return Endpoint(0, service.genesis(4), p.initial_vm, TreeHash.empty)


def record(p, index, state, vm):
    return TreeHash.leaf(b'BIissue1'+p.scope+pack('>Q',index)+state.encode()+vm)


class Archive:
    def __init__(self, p, trust, tree, raw):
        self.p, self.trust = p, trust
        self.base = service.Archive(4, p.policy, raw_view=(tree, raw))
        self.directory = Directory(TreeHash, True)
        self.states, self.native = [genesis(p)], [None]
        self.versions, self.tapes = {}, []

    def append(self, frame, rows, names):
        state = self.states[-1]
        require(frame.before == state.vm, 'ordinary control changed the source continuation')
        m, grouped = manifest.make(self.p.policy, state.state.size, rows, names,
                                   tree_catalogue=frame.journal[:8] == b'CPSRC002')
        tape, step = self.base.ingest(m, grouped, frame.journal)
        new = self.base.state
        require(step == service.statement(self.p.policy, 4, state.state, new), 'different original binary transition')
        for k, _ in grouped:
            clocks, heads = self.versions.setdefault(k, ([], []))
            clocks.append(new.size)
            heads.append(self.base.index.ends[k].top)
        self.directory.append_leaf(record(self.p, state.index+1, new, frame.after))
        self.states.append(Endpoint(state.index+1, new, frame.after, self.directory.root()))
        self.native.append(self.base.index.joint.node)
        self.tapes.append(tape)

    def job(self):
        p, trust = self.p, self.trust
        mode = trust.parts[2]
        first, last = self.states[0], self.states[-1]
        pieces = [b'BIinput1', bytes([mode]), profile_wire(p, trust.origin.encode(), trust.raw_image),
                  pack('>Q',0), first.state.encode(), first.vm, pack('>I',len(self.tapes))]
        for end, tape in zip(self.states[1:], self.tapes, strict=True):
            pieces.extend((end.vm if mode==1 else b'', field(tape)))
        claim = b'BIclaim1'+bytes([mode, p.bits])+p.scope+trust.raw_image+first.wire()+last.wire()
        return b''.join(pieces), claim

    def issuance(self, index):
        s = self.states[index]
        path = inclusion_path(self.directory.at(self.directory.count), index-1) if index else ()
        return [index, s.state.encode(), s.vm, path]

    def query(self, index, size, key, lo, hi, latest, *, current=False):
        old = self.states[index]
        require(hi <= size <= old.state.size, 'query outside the comparison cutoff')
        archive = self.base
        if not current:
            archive = copy(self.base)
            archive.state = old.state
            archive.index = copy(self.base.index)
            archive.index.joint = copy(self.base.index.joint)
            archive.index.joint.node = self.native[index]
            archive.index.ends = {}
            k = route(key)
            if k in self.versions:
                clocks, heads = self.versions[k]
                j = bisect_right(clocks, old.state.size)-1
                if j >= 0:
                    archive.index.ends[k] = SimpleNamespace(top=heads[j])
        return compact.encode(archive, size, key, lo, hi, latest)

    def best(self,index,size,key,lo,hi,latest):
        """Grant every later retained directory root and count additional catalogue openings on the wire."""
        candidates=[]
        for j in range(index,len(self.states)):
            packet=self.query(j,size,key,lo,hi,latest)
            data=caps.decode(packet)
            path=data[3]
            if len(path)==2 and len(data[5])==1:
                item=history.item_from(path[0])
                if item and item.ref.count==1:
                    pos=item.ref.first
                    singleton=terminal.one(postings.atom(pos,TreeHash.leaf(data[5][0])))
                    if history.item_wire(singleton)==path[0]:
                        path[0]=pos
            if type(path) is list and len(path)==3 and type(path[1]) is bytes and len(path[1])==48:
                header=path[1]
                compact_head=[*unpack('>QQ',header[:16]),header[16:]]
                if len(caps.encode(compact_head))<len(caps.encode(header)):
                    path[1]=compact_head
            if j==index:
                prefix=b'BSQUERY'
            elif j==len(self.states)-1:
                prefix=b'BNQUERY'
            else:
                prefix=b'BCQUERY'
                data.append(self.issuance(j))
            data[0]=prefix+data[0][-1:]
            candidates.append(caps.encode(data))
        return min(candidates,key=len)


def verify_source(trust, image, receipts, host, signed, sumdb=None):
    p, mode = trust.rules(), trust.parts[2]
    state = genesis(p)
    require(receipts, 'missing original binary source cover')
    for receipt in receipts:
        r = Reader(verified_journal(host, image, receipt))
        require(r.take(8) == b'BIclaim1' and r.number(1) == mode and r.number(1) == p.bits
                and r.take(32) == p.scope and r.take(32) == trust.raw_image,
                'different original binary verifier or source')
        old, new = Endpoint.parse(r), Endpoint.parse(r)
        r.done()
        require(old == state and old.index < new.index < p.stride, 'nonconsecutive certified binary map')
        state = new
    n, root = signed_link(trust.origin, signed, state.state, sumdb)
    return p, state, n, root


def at(source, index, encoded, vm, path):
    p, last, _, _ = source
    require(uint(index) and index <= last.index, 'unknown ordinary source cutoff')
    state = service.State.decode(encoded)
    if index:
        verify_inclusion(last.index, index-1, record(p,index,state,vm), last.history, tuple(path))
    else:
        require(state == service.genesis(4) and vm == p.initial_vm and not path, 'incorrect ordinary map genesis')
    return state


def read(source, index, state, request, packet, *, current=False):
    p, final, _, _ = source
    issued_index, size, raw, key, lo, hi, latest, expected_root = request
    require(index == issued_index and state.mapping == expected_root and hi <= size <= state.size,
            'different original ordinary map root or cutoff')
    return compact.read(service.profile(), 4, final.state if current else state, size, raw, key, lo, hi, latest, packet)


def read_best(source, index, state, request, packet):
    data=caps.decode(packet)
    require(type(data) is list and data and type(data[0]) is bytes and data[0][-1:] in (b'1',b'2'),
            'wrong ordinary cover query')
    tag,version=data[0][:-1],data[0][-1:]
    checked=state
    if tag==b'BCQUERY':
        require(len(data)==7,'missing ordinary cover')
        cover=data.pop()
        require(type(cover) is list and len(cover)==4 and cover[0]>=index,'earlier ordinary cover')
        checked=at(source,*cover)
    else:
        require(tag in (b'BSQUERY',b'BNQUERY') and len(data)==6,'incorrect ordinary selection')
        if tag==b'BNQUERY':
            checked=source[1].state
    i,size,raw,key,lo,hi,latest,root=request
    require(i==index and root==state.mapping and hi<=size<=state.size,'different original binary cutoff')
    data[0]=b'CPQUERY'+version
    path=data[3]
    if type(path) is list and len(path)==2 and type(path[0]) is int:
        require(uint(path[0]) and len(data[5])==1 and type(data[5][0]) is bytes,'missing original singleton value')
        singleton=terminal.one(postings.atom(path[0],TreeHash.leaf(data[5][0])))
        path[0]=history.item_wire(singleton)
    if type(path) is list and len(path)==3 and type(path[1]) is list:
        header=path[1]
        require(len(header)==3 and uint(header[0]) and uint(header[1]) and type(header[2]) is bytes
                and len(header[2])==32,'malformed compact ordinary head')
        path[1]=pack('>QQ',header[0],header[1])+header[2]
    return compact.read(service.profile(),4,checked,size,raw,key,lo,hi,latest,caps.encode(data))
