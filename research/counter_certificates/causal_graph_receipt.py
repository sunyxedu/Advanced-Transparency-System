"""RISC Zero wire adapter and cold reader for an original operator's independently authenticated raw pin."""

from dataclasses import dataclass, replace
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


def profile_wire(p, origin, image):
    require(Rules(origin,p.policy,p.initial_vm,image,p.bits).scope == p.scope, 'mismatched graph profile')
    return bytes([p.bits])+field(origin)+p.policy+p.initial_vm+image


def source_segment(p, origin, image, mode, start, prior, parts):
    """Journal and post-state for each source part were authenticated under its original ABI."""
    require(mode in (0,1,2) and parts and 0 <= start < p.stride, 'invalid source segment')
    old = replace(prior,rows=0)
    first = caps.decode(parts[0][1])[0]
    require(len(first) == old.size.bit_count(), 'different starting peak count')
    body = [b'MGsegin1',bytes([mode]),profile_wire(p,origin,image),pack('>Q',start),old.wire(),*first,pack('>I',len(parts))]
    for journal, source, cut in parts:
        full = source_part(journal,source)
        body.extend((journal, cut.continuation if mode==1 else b'', full[len(journal):]))
    end = start+len(parts)
    final = replace(parts[-1][2],rows=0)
    claim = b'MGsrc001'+bytes([mode,p.bits])+p.scope+pack('>QQ',start,end)+old.wire()+final.wire()
    return b''.join(body), claim


def cap_input(p, origin, image, mode, graph_id, source_id, graph_roots, segments, last, opening):
    require(graph_roots and segments and mode in (0,1,2) and all(map(digest,(graph_id,source_id))), 'invalid graph assembly')
    body = [b'MGcapin1',bytes([mode]),profile_wire(p,origin,image),graph_id,source_id,pack('>I',len(graph_roots)),*graph_roots,
            pack('>I',len(segments))]
    for end, cut in segments:
        body.extend((pack('>Q',end),replace(cut,rows=0).wire()))
    body.append(field(opening))
    claim = (b'MGcap001'+bytes([mode,p.bits])+p.scope+graph_id+source_id+graph_roots[-1]
             +pack('>Q',segments[-1][0])+last.wire())
    return b''.join(body), claim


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

    @classmethod
    def verify_cap(cls, p, receipt, verifier, cap_id, graph_id, source_id, mode):
        r = Reader(verified_journal(verifier,cap_id,receipt))
        require(mode in (0,1,2) and r.take(8) == b'MGcap001' and r.number(1) == mode and r.number(1) == p.bits
                and r.take(32) == p.scope and r.take(32) == bytes.fromhex(graph_id) and r.take(32) == bytes.fromhex(source_id),
                'unapproved source or graph verifier in the cap')
        root, last = r.take(32), r.number(8)
        require(0 < last < p.stride, 'invalid cap source horizon')
        cut = Cut.parse(r.take(153))
        r.done()
        return cls(p.scope,root,last,cut)

    def read(self, p, view, size, raw, bridge, label, low, high, latest, packet, *, issued=None):
        require(self.scope == p.scope and uint(view) and view <= self.last, 'outside verified original source coverage')
        return read_at(p,self.root,view,size,raw,bridge,label,low,high,latest,packet,issued=issued,
                       known_cut=self.terminal if view == self.last else None)
