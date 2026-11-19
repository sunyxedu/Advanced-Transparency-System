"""Canonical private tape for the W=256, B=G=4, t=40 endpoint guest and its binary control."""

from struct import pack

import checkpoint_buffer as cb
import checkpoint_routing as directory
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


def prefix(mode, before, manifest, peaks):
    return bytearray(b"CPWIT001"+bytes([mode])+before.encode()+manifest.statement()
                     +b"".join(peaks)+b"".join(manifest.roots)+manifest.entries())
