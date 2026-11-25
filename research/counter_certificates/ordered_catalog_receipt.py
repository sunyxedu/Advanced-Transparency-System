"""Detached hash verification for ordered catalogue splices and complete original-key windows."""

from hashlib import sha256

from cbor2 import CBORDecodeError
from ct_semantic_index import varint
from external_prefix_caps import decode, encode
from ordered_catalog_splice import Head, Node, assemble, parent
from packed_digit_runs import require


EMPTY = sha256(b'ATS-sort-empty-v1\0').digest()


def digest(node):
    return EMPTY if node is None else node.head.digest


def _encode(trees, stops):
    flags = bytearray()
    bits = 0
    heads = []
    names = set()
    for root in trees:
        visit = [root] if root is not None else []
        while visit:
            v = visit.pop()
            if not bits%8:
                flags.append(0)
            opened = v not in stops
            flags[-1] |= int(opened) << (bits%8)
            bits += 1
            if opened:
                require(v.left is not None and v.right is not None, 'cannot open opaque catalogue row')
                visit.extend((v.right,v.left))
            else:
                h = v.head
                names.update((h.lo[0],h.hi[0]))
                heads.append(h)
    # Sorted shared names let both input cuts use the same length framing and dictionary.
    keys = sorted(names)
    idx = {key:i for i,key in enumerate(keys)}
    words = bytearray()
    for h in heads:
        words.extend(varint(h.n)+varint(h.height)+varint(idx[h.lo[0]])+varint(h.lo[1]))
        if h.n > 1:
            words.extend(varint(idx[h.hi[0]])+varint(h.hi[1]))
        words.extend(h.body)
    return encode([b'CATcut01',keys,bits,bytes(flags),bytes(words)])


def _decode(roots, packet):
    from compact_manifest_projection import natural
    from monotone_graph import Reader
    try:
        envelope = decode(packet)
    except CBORDecodeError as exc:
        raise ValueError('malformed ordered catalogue proof') from exc
    require(type(envelope) is list and len(envelope) == 5, 'invalid catalogue envelope')
    tag,keys,bits,flags,words = envelope
    require(tag == b'CATcut01' and type(keys) is list and all(type(k) is bytes for k in keys)
            and all(a < b for a,b in zip(keys,keys[1:])) and type(bits) is int and bits >= 0
            and type(flags) is bytes and len(flags) == (bits+7)//8 and (not bits%8 or not flags[-1] >> (bits%8))
            and type(words) is bytes, 'invalid catalogue cut framing')
    cur = Reader(words)
    pos = 0
    def coord():
        index = natural(cur)
        require(index < len(keys), 'invalid catalogue key reference')
        return keys[index],natural(cur)
    components = []
    for pin in roots:
        if pin == EMPTY:
            components.append((None,[]))
            continue
        visit, values, pieces = [False],[],[]
        while visit:
            if visit.pop():
                b = values.pop()
                values[-1] = parent(values[-1],b)
                continue
            require(pos < bits, 'truncated authenticated source cut')
            opened = flags[pos//8] >> (pos%8) & 1
            pos += 1
            if opened:
                visit.extend((True,False,False))
            else:
                n,height,lo = natural(cur),natural(cur),coord()
                hi = coord() if n > 1 else lo
                v = Node(Head(n,height,lo,hi,cur.take(32)))
                pieces.append(v)
                values.append(v)
        require(len(values) == 1 and digest(values[0]) == pin, 'catalogue cut differs from previously accepted root')
        components.append((values[0],pieces))
    cur.done()
    require(pos == bits, 'unused historical source cut')
    return components


def merge_packet(left,right,pieces):
    return _encode((left,right),{v for _,v in pieces})


def certified_pieces(old_heads, packet):
    require(len(old_heads) == 2, 'two prior catalogue roots required')
    components = _decode(old_heads,packet)
    queues = [list(reversed(row)) for _,row in components]
    original = []
    while all(queues):
        side = int(queues[0][-1].head.lo > queues[1][-1].head.lo)
        v = queues[side].pop()
        require(v.head.hi < queues[1-side][-1].head.lo, 'source pieces interleave or repeat a key/ordinal')
        original.append(v)
    for q in queues:
        original.extend(reversed(q))
    return original


def verify_merge(old_heads, packet, *, result=None, height=None):
    original = certified_pieces(old_heads,packet)
    root = assemble(original)
    require(result is None or digest(root) == result, 'new catalogue does not commit to the exact sorted merge')
    if height is not None:
        require(root is None or root.head.height <= height, 'new sorted catalogue exceeded the height limit')
    return digest(root),len(original)


def proposed_packet(left,right,pieces,new):
    """The shape is advice. Each old piece must appear once in sorted order regardless of its source."""
    cut = merge_packet(left,right,pieces)
    stop = {v for _,v in pieces}
    bits = bytearray()
    n = 0
    stack = [new] if new is not None else []
    while stack:
        v = stack.pop()
        if not n%8:
            bits.append(0)
        if v not in stop:
            require(v.left is not None and v.right is not None, 'proposed layout introduced an unknown row')
            bits[-1] |= 1 << (n%8)
            stack.extend((v.right,v.left))
        n += 1
    return encode([b'CATshape1',cut,n,bytes(bits)])


def verify_proposed(old_heads,packet,*,result=None,height=None):
    tag,cut,n,bits = decode(packet)
    pieces = certified_pieces(old_heads,cut)
    require(tag == b'CATshape1' and n == max(0,2*len(pieces)-1) and type(bits) is bytes
            and len(bits) == (n+7)//8 and (not n%8 or not bits[-1] >> (n%8)), 'bad output shape')
    tasks = [False] if pieces else []
    out = []
    k = j = 0
    while tasks:
        if tasks.pop():
            b = out.pop()
            out[-1] = parent(out[-1],b)
        else:
            require(k < n,'truncated output layout')
            fork = bits[k//8] >> (k%8) & 1
            k += 1
            if fork:
                tasks.extend((True,False,False))
            else:
                require(j < len(pieces),'extra old subtree request')
                out.append(pieces[j])
                j += 1
    require(k == n and j == len(pieces),'incomplete output layout')
    root = out[0] if out else None
    require(result is None or digest(root) == result,'wrong verified sorted output')
    require(height is None or root is None or root.head.height <= height,'proposed layout too high')
    return digest(root),j


def _disjoint(h,key,lo,hi):
    return h.hi < (key,lo) or h.lo >= (key,hi)


def query_packet(roots,key,lo,hi,*,latest=False):
    require(type(key) is bytes and 0 <= lo <= hi < 1 << 64, 'invalid source window')
    if lo == hi:
        return b''
    stops = set()
    for root in roots:
        found = False
        stack = [root] if root is not None else []
        while stack:
            v = stack.pop()
            if found or _disjoint(v.head,key,lo,hi) or v.head.n == 1:
                stops.add(v)
                if latest and not _disjoint(v.head,key,lo,hi) and v.head.n == 1:
                    found = True
            else:
                stack.extend((v.left,v.right))
    return _encode(roots,stops)


def verify_query(pins,key,lo,hi,packet,*,latest=False):
    require(type(key) is bytes and 0 <= lo <= hi < 1 << 64, 'invalid requested source window')
    if lo == hi:
        require(not packet,'unexpected evidence for an empty time interval')
        return []
    hits = []
    for _,row in _decode(pins,packet):
        for v in (reversed(row) if latest else row):
            if _disjoint(v.head,key,lo,hi):
                continue
            require(v.head.n == 1 and v.head.lo[0] == key and lo <= v.head.lo[1] < hi,
                    'relevant historical source region left unopened')
            hits.append((v.head.lo[1],v.head.body))
            if latest:
                break
    require(all(a[0] < b[0] for a,b in zip(hits,hits[1:])), 'overlapping original chronological catalogues')
    return hits[-1:] if latest else hits
