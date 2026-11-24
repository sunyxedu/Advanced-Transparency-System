"""Prevent an earlier fake first value from appearing in a future enclosing catalogue."""

from owner_bucket_bridges import capacity, cell_hash, check_edge, open_range
from owner_bucket_wire import geometry
from packed_digit_runs import require


def absence(arc, a, n, position, window, previous=0):
    levels = []
    for level,(start,width) in enumerate(geometry(a,n,position,previous)):
        rows = arc.range_proof(start,width,window)
        require(len(rows)<=2, 'owner first-value interval has internal occupied buckets')
        tracked = level==0 or (start//width)%2==0
        levels.append([(i,cell,None if level else path,body if tracked else None)
                       for i,cell,path,body in rows])
    return levels


def read_absence(anchor, profile, position, window, packet, previous=0):
    u,v = window
    require(u<v, 'empty interval needs no first-value proof')
    spans = tuple(geometry(anchor.a,anchor.n,position,previous))
    require(len(packet)==len(spans), 'missing first-value monitoring level')
    allowed = set()
    for level,((a,n),rows) in enumerate(zip(spans,packet,strict=True)):
        require(1<=len(rows)<=2,'noncanonical empty prefix span')
        tracked = level==0 or (a//n)%2==0
        rhs = position >= a+n//2
        next_allowed = set()
        last = None
        cap = capacity(profile,n)
        for i,cell,path,body in rows:
            h = cell_hash(a,n,i,cell)
            lo,hi = cell[:2]
            if level==0:
                require(check_edge((n+cap-1)//cap,i,h,path)==anchor.table,'different first-value source')
            else:
                require(path is None and (i,h) in allowed,'substituted prior first-value range')
            if last is None:
                require(lo<=u<hi,'unprotected beginning of first-value range')
            else:
                require(last==(i-1,lo) and lo<v,'gap or extra first-value bucket')
            if tracked:
                matches = []
                require(open_range(cell[2],(lo,hi),window,body,matches)==cell[3] and not matches,
                        'earlier entry for an apparently new owner')
            else:
                require(body is None,'unrequested inactive-catalogue range')
            next_allowed.update(map(tuple,cell[5 if rhs else 4]))
            last = i,hi
        require(v<=last[1],'unprotected end of first-value range')
        allowed = next_allowed
