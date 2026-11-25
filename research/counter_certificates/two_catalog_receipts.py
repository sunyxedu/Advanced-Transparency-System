"""Use short grouping instructions separately, or one three-source cut when both roots are requested."""

from compact_manifest_projection import natural
from ct_semantic_index import varint
from external_prefix_caps import encode,decode
from issued_catalog_splice import multiway
from monotone_graph import Reader
from next_catalog_splice import causal,solve
from ordered_catalog_receipt import _decode,_encode,certified_pieces,digest,merge_packet
from ordered_catalog_splice import assemble,splice
from packed_digit_runs import require


def lengths(n,sizes):
    require(n > 0 and all(type(s) is int and s > 0 for s in sizes) and sum(sizes) == n,'invalid grouping')
    if len(sizes) == 1 or len(sizes) == n:
        return b'\0'
    if sizes == [2]*(n//2)+([1] if n%2 else []):
        return b'\1'
    bits = bytearray((n-1+7)//8)
    seen = 0
    for s in sizes[:-1]:
        seen += s
        d,a = divmod(seen-1,8)
        bits[d] |= 1 << a
    delta = b''.join(varint(x-1) for x in sizes[:-1])
    return min((b'\2'+bytes(bits),b'\3'+delta),key=len)


def groups(data, count):
    require(type(data) is bytes and data and count >= 1,'truncated output grouping')
    kind,payload = data[0],data[1:]
    if kind <= 1:
        require(not payload,'extra grouping bytes')
        return [count] if kind == 0 else [2]*(count//2)+([1] if count%2 else [])
    if kind == 2:
        n = count-1
        require(len(payload) == (n+7)//8 and (not n%8 or not payload[-1] >> (n%8)),
                'malformed grouping boundary bitmap')
        ends = [0,*[i+1 for i in range(n) if payload[i//8] >> (i%8) & 1],count]
        return [b-a for a,b in zip(ends,ends[1:])]
    require(kind == 3,'unknown cut grouping')
    r = Reader(payload)
    parts = []
    used = 0
    while r.at < len(r.data):
        x = natural(r)+1
        used += x
        require(used < count,'group sizes exceed source result')
        parts.append(x)
    return [*parts,count-used]


def hinted(a,b,pieces,sizes):
    return encode([b'CATgrp01',merge_packet(a,b,pieces),lengths(len(pieces),sizes)])


def read_hinted(old,wire,expected,height):
    tag,cut,info = decode(wire)
    require(tag == b'CATgrp01','wrong sorted grouped-splice receipt')
    x = certified_pieces(old,cut)
    pos,units = 0,[]
    for s in groups(info,len(x)):
        units.append(assemble(x[pos:pos+s]))
        pos += s
    root = assemble(units)
    require(root is not None and digest(root) == expected and root.head.height <= height,
            'conditional grouping changed the advertised old-root output')
    return digest(root),len(x)


def common_cut(a,b,c):
    pieces = multiway([a,b,c],[])
    return _encode([a,b,c],{v for _,v in pieces})


def both_from_cut(old,wire,mode):
    require(len(old) == 3,'need all three authentic sources')
    source = _decode(old,wire)
    a,b,c = [r for r,_ in source]
    if mode == 'two-stage':
        first,last,one,two,_ = solve(a,b,c)
    else:
        require(mode in ('minimum-height','causal'),'unknown merge schedule')
        first,one = splice(a,b) if mode == 'minimum-height' else causal(a,b)
        last,two = splice(first,c)
    return digest(first),digest(last),len(one)+len(two)-4
