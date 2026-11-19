"""Canonical private tape for the W=256, B=G=4, t=40 endpoint guest and its binary control."""

from struct import pack

import checkpoint_buffer as cb
import checkpoint_routing as directory
import checkpoint_shared_cut as shared
import deferred_terminal as bucket
import nested_routing as nested
from packed_digit_runs import require


def row(out, key, ref):
    out.extend(key.to_bytes(32, "big"))
    out.extend(cb.compact_ref(ref))


def descriptor(out, d):
    if d is None:
        out.append(0)
    elif type(d) is nested.Tip:
        out.append(1)
        out.extend(d.key.to_bytes(32,"big")+d.head.encode())
    else:
        require(type(d) is directory.Page and type(d.local) is cb.Literal, "unsupported endpoint descriptor")
        bits = 2*d.level
        out.extend((2, d.level))
        out.extend(directory.packed(d.start >> (256-bits), bits))
        out.append(d.mask)
        if d.mask:
            out.extend(d.children)
        v = d.local
        out.append(v.size)
        if v.size == 1:
            row(out,*v.body)
        elif v.size:
            out.extend(directory.packed(v.tags, 8*v.size)+v.body)


def posting(out, op):
    out.append(len(op.prior))
    for item in op.prior:
        out.extend(item.encode())
    out.extend(op.old+op.new)


def endpoint(out, op):
    descriptor(out,op.old)
    if type(op.tail) is tuple:
        for change in op.tail:
            posting(out,change)
        return
    opened = op.full.buffer.opening if op.full is not None else op.tail.opening
    if opened is not None:
        for k, h in opened:
            row(out,k,h)
    if op.full is not None:
        release = op.full
        require(release.buffer.grouping is None and not release.buffer.peaks, "unsupported nonliteral close")
        out.extend(b"".join(release.cut.values))
        out.append(len(release.cut.siblings))
        out.extend(b"".join(release.cut.siblings))
        for child in release.children:
            endpoint(out,child)


def joint(out, cut, changes):
    out.extend(cut)
    for old, change in changes:
        out.append(int(old is not None))
        if old is not None:
            out.extend(old.encode())
        posting(out,change)


def compact_item(out, item):
    out.extend(pack(">Q",item.inputs))
    if item.inputs == 1:
        require(item.height == 0, "malformed singleton terminal")
        out.extend(cb.compact_ref(item.ref))
    else:
        out.append(min(item.height,255))
        if item.height>=255:
            out.extend(pack(">H",item.height))
        out.extend(cb.compact_ref(item.ref)+item.root)


def compact_update(out, change, *, known):
    n = len(change.prior)
    if n == 0:
        require(change.old == b"" and change.new == bytes([0]), "invalid genesis terminal update")
        if not known:
            out.append(0)
        return
    out.append(n)
    if n == 1:
        require(change.old == bytes([0]) and change.new == bytes([0,0,1]), "wrong single-piece topology")
        if not known:
            compact_item(out,change.prior[0])
        return
    for part in change.prior:
        compact_item(out,part)
    out.extend(change.old+change.new)


def old_cut(out, old):
    if old is None:
        out.append(0)
    elif type(old) is nested.Tip:
        out.append(1)
        out.extend(old.key.to_bytes(32,"big"))
        compact_item(out,old.head)
    else:
        require(type(old) is shared.OldPage,"invalid old shared page")
        out.extend((2,old.level))
        bits = old.level*2
        out.extend(directory.packed(old.start >> (256-bits),bits))
        out.append(old.bitmap)
        if type(old.buffer) is cb.Literal:
            out.append(128 | old.buffer.size)
            out.extend(directory.packed(old.buffer.tags,8*old.buffer.size)+old.buffer.body)
        else:
            out.append(len(old.buffer))
            for k,h in old.buffer:
                row(out,k,h)
        if type(old.edges) is shared.EdgeCut:
            out.append(old.edges.touched)
            for child in old.edges.children:
                old_cut(out,child)
            out.append(len(old.edges.siblings))
            out.extend(b"".join(old.edges.siblings))
        else:
            out.append(0)
            if old.bitmap:
                out.extend(old.edges)


def shared_endpoint(out, rows, op):
    if rows:
        old_cut(out,op.old)
        for change in op.postings:
            compact_update(out,change,known=True)
    else:
        require(op == shared.Proof(None,()),"unneeded shared bytes")


def shared_joint(out, cut, changes):
    for _, op in changes:
        compact_update(out,op,known=False)
    out.extend(cut)


def bucket_header(out, state):
    b,t = state.base,state.tail
    out.append(b.size)
    if b.size:
        out.extend(b.tags.to_bytes(b.size,"big")+b.root)
    out.append(t.size)
    if t.size:
        out.extend(pack(">Q",t.mask)+t.root)


def bucket_cut(out, p, node, catalogues):
    if node is None:
        out.append(0)
        return
    if type(node) is bucket.State:
        full = catalogues.pop(node,None)
        if full is None:
            out.append(1)
            bucket_header(out,node)
        else:
            out.extend((2,len(full.base)))
            for k,h in full.base:
                out.extend(k.to_bytes(32,"big")+h)
            out.append(len(full.fragments))
            for part in full.fragments:
                out.append(len(part))
                for k,h in part:
                    row(out,k,h)
        return
    require(type(node) is shared.OldPage,"incorrect old terminal directory")
    bits = p.bits*node.level
    out.extend((3,node.level))
    out.extend(directory.packed(node.start >> (256-bits),bits))
    if not p.direct:
        out.append(node.bitmap)
        if type(node.buffer) is cb.Literal:
            out.append(128|node.buffer.size)
            out.extend(node.buffer.tags.to_bytes(node.buffer.size,"big")+node.buffer.body)
        else:
            out.append(len(node.buffer))
            for key,h in node.buffer:
                row(out,key,h)
    if type(node.edges) is shared.EdgeCut:
        out.append(node.edges.touched)
        for entry in node.edges.children:
            bucket_cut(out,p,entry,catalogues)
        out.append(len(node.edges.siblings))
        out.extend(b"".join(node.edges.siblings))
    else:
        out.append(0)
        if node.bitmap:
            out.extend(node.edges)


def terminal_buckets(out,p,rows,proof):
    if not rows:
        require(proof.old is None and not proof.compactions,"nonempty old bucket view")
        return
    catalogues = {}
    for compact in proof.compactions:
        b,_ = bucket.static(p.bucket,compact.base)
        tail = bucket.EMPTY_TAIL
        for part in compact.fragments:
            tail = bucket.extend(p.bucket,tail,part)
        if b.size+tail.size:
            state = bucket.State(b,tail)
            require(state not in catalogues,"shared original bucket consumed twice")
            catalogues[state] = compact
    bucket_cut(out,p,proof.old,catalogues)
    require(not catalogues,"missing original bucket compaction")
    for compact in proof.compactions:
        for op in compact.appends:
            compact_update(out,op,known=False)


def prefix(mode, before, manifest, peaks, statement):
    return bytearray(b"CPWIT001"+bytes([mode])+before.encode()+statement
                     +b"".join(peaks)+b"".join(manifest.roots)+manifest.entries())
