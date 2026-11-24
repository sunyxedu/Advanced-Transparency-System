"""Encode only the fields an owner cannot reconstruct from its occurrence and frozen schedule."""

from owner_bucket_bridges import LOW, HIGH, capacity, cell_hash, fold_local, word
from packed_digit_runs import require


def geometry(a,n,p,previous):
    require(a <= p < a+n and 0 <= previous < n and not n & (n-1) and not previous & (previous-1),
            'invalid chronological owner span')
    while n > previous:
        yield a,n
        n //= 2
        a += n if p >= a+n else 0


def pack_link(links, single, next_cell):
    words = [None if next_cell == (i,h) else h for i,h in links]
    if single:
        require(len(links)==1 and links[0][0]==0, 'invalid size-one table')
        return words[0]
    return [links[0][0],words]


def unpack_link(raw, single, next_cell):
    base, seq = (0,[raw]) if single else raw
    require(type(base) is int and base >= 0 and 1 <= len(seq) <= 5,'bad child link')
    out = []
    for i,h in enumerate(seq,base):
        if h is None:
            require(next_cell is not None and next_cell[0]==i,'missing disclosed descendant')
            h = next_cell[1]
        require(word(h),'invalid opaque reference')
        out.append((i,h))
    return tuple(out)


def pack(anchor, cap, p, q, value, packet, previous=0):
    proofs, steps = packet
    out, below = [], None
    spans = list(geometry(anchor.a,anchor.n,p,previous))
    for (a,n),step in reversed(list(zip(spans,steps,strict=True))):
        if step is None:
            out.append(None)
            below = None
            continue
        i,cell,local = step
        m = capacity(cap,n)
        count = (n+m-1)//m
        data = []
        if count>1:
            data.append(i)
        if i:
            data.append(cell[0])
        if i+1<count:
            data.append(cell[1])
        if local is not None:
            require(tuple(local[0]) == (q,value),'incorrect claimed owner row')
            data.append(local[1])
        else:
            data.append(cell[3])
        if n>1:
            single = n//2 <= capacity(cap,n//2)
            right = p >= a+n//2
            data.extend((pack_link(cell[4],single,None if right else below),
                         pack_link(cell[5],single,below if right else None)))
        below = (i,cell_hash(a,n,i,cell))
        out.append(data)
    return proofs, list(reversed(out))


def unpack(anchor, cap, p, q, value, packet, previous=0, *, live_only=True):
    proofs, encoded = packet
    spans = list(geometry(anchor.a,anchor.n,p,previous))
    require(len(spans)==len(encoded),'omitted chronological level')
    steps, below = [], None
    for level in reversed(range(len(spans))):
        data = encoded[level]
        if data is None:
            steps.append(None)
            below = None
            continue
        a,n = spans[level]
        m = capacity(cap,n)
        count = (n+m-1)//m
        fields = iter(data)
        i = next(fields) if count>1 else 0
        require(type(i) is int and 0<=i<count,'bad bucket index')
        lo = next(fields) if i else LOW
        hi = next(fields) if i+1<count else HIGH
        rows = min(m,n-i*m)
        x = next(fields)
        tracked = not live_only or level==0 or (a//n)%2==0
        if tracked:
            proof = [(q,value),x]
            h = fold_local(lo,hi,rows,q,proof)
        else:
            require(word(x),'missing intermediate local commitment')
            proof,h = None,x
        left = right = ()
        if n>1:
            single = n//2 <= capacity(cap,n//2)
            rhs = p>=a+n//2
            left = unpack_link(next(fields),single,None if rhs else below)
            right = unpack_link(next(fields),single,below if rhs else None)
        require(not list(fields),'trailing owner data')
        cell = (lo,hi,rows,h,left,right)
        below = (i,cell_hash(a,n,i,cell))
        steps.append((i,cell,proof))
    return proofs,list(reversed(steps))
