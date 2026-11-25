"""Authenticate whole runs of returned source rows using their bodies, positions and actual catalogue shape."""

from dataclasses import dataclass
from hashlib import sha256

from compact_manifest_projection import natural
from ct_semantic_index import varint
from external_prefix_caps import decode, encode
from monotone_graph import Reader
from ordered_catalog_receipt import EMPTY
from ordered_catalog_splice import Head, assemble, balanced, leaf, parent
from packed_digit_runs import require
from rank_page_cover import split_size


def number_list(ps,lo):
    out = bytearray()
    previous = lo-1
    for p in ps:
        require(p > previous,'unordered raw result positions')
        out.extend(varint(p-previous-1))
        previous = p
    return bytes(out)


def positions(ps,lo,hi):
    d = number_list(ps,lo)
    choices = [(0,d)]
    if hi-lo <= 8*max(len(d),8):
        selected = set(ps)
        choices.append((1,number_list((p for p in range(lo,hi) if p not in selected),lo)))
        bits = bytearray((hi-lo+7)//8)
        for p in ps:
            bits[(p-lo)//8] |= 1 << ((p-lo)%8)
        choices.append((2,bytes(bits)))
    return min(choices,key=lambda c:len(c[1]))


def unpositions(kind,data,lo,hi,count):
    require(type(data) is bytes and kind in (0,1,2),'invalid position vector')
    if kind == 2:
        span = hi-lo
        require(len(data) == (span+7)//8 and (not span%8 or not data[-1] >> (span%8)), 'invalid position bitmap')
        ps = [p for p in range(lo,hi) if data[(p-lo)//8] >> ((p-lo)%8) & 1]
    else:
        src = Reader(data)
        p = lo-1
        ps = []
        while src.at < len(src.data):
            p += 1+natural(src)
            require(p < hi,'position outside the requested window')
            ps.append(p)
        if kind == 1:
            require(hi-lo-len(ps) == count, 'wrong complement extent')
            missing = set(ps)
            ps = [p for p in range(lo,hi) if p not in missing]
    require(len(ps) == count,'returned positions and raw records differ')
    return ps


def shape(node,method):
    if node.head.n == 1 or node.head.height == (node.head.n-1).bit_length() and node.head.n&(node.head.n-1) == 0:
        return 0,b''
    if method in ('patricia','cartesian'):
        return 3 if method == 'patricia' else 4,b''
    rf = med = True
    bits = bytearray()
    i = 0
    stack = [node]
    while stack:
        v = stack.pop()
        n = v.head.n
        if not i%8:
            bits.append(0)
        if n > 1:
            bits[-1] |= 1 << (i%8)
            a,b = v.left,v.right
            rf &= a.head.n == split_size(n)
            med &= a.head.n == n//2
            stack.extend((b,a))
        i += 1
    if rf or med:
        return (0 if rf else 1),b''
    return 2,bytes(bits)


def rebuild(nodes,kind,bits):
    n = len(nodes)
    if kind in (0,1,3,4):
        require(not bits,'redundant subtree shape')
        if kind == 0:
            return assemble(nodes)
        if kind == 1:
            return balanced(nodes)
        from catalog_splice_controls import fresh_directory
        return fresh_directory(nodes,'published-patricia' if kind == 3 else 'published-cartesian')
    length = 2*n-1
    require(kind == 2 and len(bits) == (length+7)//8 and (not length%8 or not bits[-1] >> (length%8)),
            'wrong bounded result-tree shape')
    pending, stack = [False],[]
    i = j = 0
    while pending:
        if pending.pop():
            b = stack.pop()
            stack[-1] = parent(stack[-1],b)
        else:
            require(i < length,'truncated result tree')
            if bits[i//8] >> (i%8) & 1:
                pending.extend((True,False,False))
            else:
                require(j < n,'excess result leaf')
                stack.append(nodes[j])
                j += 1
            i += 1
    require(i == length and j == n,'incomplete returned subtree')
    return stack[0]


def produce(peaks,key,lo,hi,latest,ps,mode):
    if lo == hi:
        require(not ps,'unexpected result on an empty interval')
        return b''
    require(not latest or len(ps) <= 1,'multiple latest answers')
    low = ps[0] if latest and ps else lo
    agenda = []
    hidden_names = set()
    k = 0
    for root in peaks:
        terms = []
        pending = [(root,-1)]
        last_left = first_right = None
        while pending:
            v,side = pending.pop()
            h = v.head
            if h.hi < (key,low):
                last_left = len(terms)
                terms.append(('left',v,side))
            elif h.lo >= (key,hi):
                if first_right is None:
                    first_right = len(terms)
                terms.append(('right',v,side))
            elif (key,low) <= h.lo and h.hi < (key,hi):
                require(k+h.n <= len(ps) and h.lo == (key,ps[k]) and h.hi == (key,ps[k+h.n-1]),
                        'wrong honest output block')
                terms.append(('result',v,side))
                k += h.n
            else:
                require(h.n > 1,'unclassified native result')
                terms.append(('branch',v,side))
                pending.extend(((v.right,1),(v.left,0)))
        for i,(op,v,side) in enumerate(terms):
            light = (op == 'left' and i != last_left and side == 0 or op == 'right' and i != first_right and side == 1)
            if op in ('left','right'):
                if not light or op == 'left':
                    hidden_names.add(v.head.lo[0])
                if not light or op == 'right':
                    hidden_names.add(v.head.hi[0])
            agenda.append((op,v,light))
    require(k == len(ps),'unaccounted expected source answers')
    names = sorted(hidden_names)
    number = {v:i for i,v in enumerate(names)}
    def coord(c):
        return varint(number[c[0]])+varint(c[1])
    tape = bytearray()
    for op,v,light in agenda:
        h = v.head
        if op == 'branch':
            tape.append(0)
        elif op == 'result':
            kind,tree = shape(v,mode.removeprefix('published-').removeprefix('single-'))
            tape.append(5+kind)
            tape.extend(varint(h.n)+tree)
        else:
            right = op == 'right'
            tape.append(1+int(right)+2*int(light))
            tape.extend(varint(h.n)+varint(h.height))
            if light:
                tape.extend(coord(h.hi if right else h.lo)+h.digest)
            else:
                tape.extend(coord(h.lo))
                if h.n > 1:
                    tape.extend(coord(h.hi))
                tape.extend(h.body)
    which,packed = positions(ps,lo,hi)
    return encode([b'CAT-run1',names,which,packed,bytes(tape)])


@dataclass(slots=True)
class Partial:
    n: int
    height: int
    lo: object
    hi: object
    digest: bytes


def receive(pins,key,lo,hi,latest,wire,raw_hashes):
    if lo == hi:
        require(not wire and not raw_hashes,'unexpected empty-window evidence')
        return []
    tag,names,which,packed,stream = decode(wire)
    require(tag == b'CAT-run1' and type(names) is list and all(type(k) is bytes for k in names)
            and all(a < b for a,b in zip(names,names[1:])) and 0 <= lo < hi < 1 << 64 and type(key) is bytes,
            'malformed returned-run query')
    ps = unpositions(which,packed,lo,hi,len(raw_hashes))
    require(not latest or len(ps) <= 1,'multiple latest occurrences')
    low = ps[0] if latest and ps else lo
    src = Reader(stream)
    current = 0
    def coord():
        k = natural(src)
        require(k < len(names),'unbound hidden source name')
        return names[k],natural(src)
    for pin in pins:
        if pin == EMPTY:
            continue
        pending,values = [(-1,False)],[]
        phase = 0
        left_bound = True
        while pending:
            side,done = pending.pop()
            if done:
                b = values.pop()
                a = values.pop()
                require(a.lo is not None and b.hi is not None,'missing consumed interval endpoints')
                if a.hi is not None and b.lo is not None:
                    require(a.hi < b.lo,'out-of-order opened catalogue branches')
                body = sha256(b'ATS-sort-children-v1\0'+a.digest+b.digest).digest()
                values.append(Head(a.n+b.n,1+max(a.height,b.height),a.lo,b.hi,body))
                continue
            op = src.number(1)
            if op == 0:
                pending.extend(((-1,True),(1,False),(0,False)))
            elif 5 <= op <= 9:
                require(phase != 2 and left_bound, 'out-of-order or unguarded returned region')
                phase = 1
                n = natural(src)
                require(1 <= n <= len(ps)-current,'wrong number of returned leaves')
                nodes = [leaf(key,ps[i],raw_hashes[i]) for i in range(current,current+n)]
                bits = src.take((2*n-1+7)//8) if op == 7 else b''
                values.append(rebuild(nodes,op-5,bits).head)
                current += n
            else:
                require(1 <= op <= 4,'unknown source op')
                right,light = (op-1)%2,op>=3
                if right:
                    require(left_bound and (phase == 2 or not light),'missing authenticated first right guard')
                    phase = 2
                else:
                    require(phase == 0,'extraneous left region')
                    left_bound = not light
                n,h = natural(src),natural(src)
                x = coord()
                if light:
                    require(side == right and 1 <= n < 1 << 64 and (n-1).bit_length() <= h < n,
                            'malformed directional side')
                    values.append(Partial(n,h,None if right else x,x if right else None,src.take(32)))
                else:
                    z = coord() if n > 1 else x
                    require(z < (key,low) if not right else x >= (key,hi),'unauthenticated exclusion boundary')
                    values.append(Head(n,h,x,z,src.take(32)))
        require(left_bound and len(values) == 1 and values[0].digest == pin,'old native catalogue root or guard differs')
    src.done()
    require(current == len(ps),'unused supplied original rows')
    return list(zip(ps,raw_hashes,strict=True))
