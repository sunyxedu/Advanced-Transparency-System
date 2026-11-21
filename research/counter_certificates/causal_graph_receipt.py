"""RISC Zero wire adapter and cold reader for an original operator's independently authenticated raw pin."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from causal_graph_cells import Cut, Rules
from causal_graph_log import genesis, read_at
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from monotone_graph import Reader, field
from packed_digit_runs import require
from vindex_history import digest, uint


def source_part(frame, public_evidence):
    _, roots, groups = caps.decode(public_evidence)
    parts = [frame, pack('>I',len(roots)), *roots, pack('>I',len(groups))]
    for key, events in groups:
        parts.extend((key, pack('>I',len(events))))
        for pos, leaf in events:
            parts.extend((pack('>Q',pos), leaf))
    return b''.join(parts)


def guest_input(p, origin, image, before, after, patch, sources=()):
    require(all(map(digest, (before, after, image))) and Rules(origin,p.policy,p.initial_vm,image,p.bits).scope == p.scope,
            'guest profile differs from original source')
    mode = int(bool(sources))
    body = b'MGguest1' + bytes([mode,p.bits]) + field(origin) + p.policy + p.initial_vm + image + before + after + field(patch)
    if mode:
        require(p.initial_vm == sha256(b'MGstateless1'+image).digest() and before == genesis(p).root,
                'block-source proof must start from its original genesis')
        body += pack('>I',len(sources))+b''.join(source_part(raw, evidence) for raw,evidence in sources)
    return body


def expected(p, old, new, *, frame=0, cut=None):
    mode = int(cut is not None)
    data = b'MGclaim1'+bytes([mode,p.bits])+p.scope+old+new
    return data + (pack('>Q',frame)+cut.wire() if mode else b'')


@dataclass(frozen=True, slots=True)
class Certificate:
    scope: bytes
    root: bytes
    last: int
    terminal: Cut

    @classmethod
    def verify(cls, p, receipt, verifier, image_id):
        r = Reader(verified_journal(verifier,image_id,receipt))
        require(r.take(8) == b'MGclaim1' and r.number(1) == 1 and r.number(1) == p.bits and r.take(32) == p.scope,
                'wrong cold graph theorem or original profile')
        require(r.take(32) == genesis(p).root, 'cold graph certificate has an untrusted initial graph')
        root, last = r.take(32), r.number(8)
        require(0 < last < p.stride, 'invalid certified source horizon')
        cut = Cut.parse(r.take(153))
        r.done()
        return cls(p.scope,root,last,cut)

    def read(self, p, view, size, raw, bridge, label, low, high, latest, packet, *, issued=None):
        require(self.scope == p.scope and uint(view) and view <= self.last, 'outside verified original source coverage')
        return read_at(p,self.root,view,size,raw,bridge,label,low,high,latest,packet,issued=issued)
