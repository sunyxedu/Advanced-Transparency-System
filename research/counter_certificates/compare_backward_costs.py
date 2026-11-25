"""Measure actual hashes and old-row artifacts in the matched held-root protocol."""

from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import sys


@contextmanager
def watch_hashes():
    calls=[0,0]
    standard=sha256
    class Meter:
        def __init__(self, data=b''):
            self.h=standard(data);self.n=len(data)
        def update(self,data):self.h.update(data);self.n+=len(data)
        def digest(self):
            calls[0]+=1;calls[1]+=(self.n+9+63)//64;return self.h.digest()
        def hexdigest(self):
            calls[0]+=1;calls[1]+=(self.n+9+63)//64;return self.h.hexdigest()
        def copy(self):
            v=Meter();v.h=self.h.copy();v.n=self.n;return v
    changed=[]
    base=Path(__file__).resolve().parent
    for module in tuple(sys.modules.values()):
        fn=getattr(module,'__file__',None)
        if fn and Path(fn).parent==base and getattr(module,'sha256',None) is standard:
            module.sha256=Meter;changed.append(module)
    try:yield calls
    finally:
        for module in changed:module.sha256=standard


def point_costs(arm,proof):
    if not proof or arm not in ('rd','hyp'):return {}
    mode,item,_=proof
    if arm=='hyp':
        _,rows,sides=item
        return dict(distinct_rows=len(rows),ordinary_time_frontier_words=len(sides)//32,
                    opened_pointer_field_bytes=sum(len(r[-1]) for r in rows),directory_row_hashes=len(rows),
                    time_joins=len(rows)+len(sides)//32-1)
    if mode%2==0:
        hops=[h for p in item for h in p[2]]
        return dict(distinct_rows=len({v[0] for v in hops}),row_headers_on_wire=len(hops),
                    local_siblings=sum(len(h[4])+len(h[5]) if len(h)==6 else 1 for h in hops))
    _,rs=item
    return dict(distinct_rows=len(rs),row_headers_on_wire=len(rs),outgoing_cells=sum(len(edges) for r in rs for j,edges,_s in r[4]),
                local_siblings=sum(sum(len(w)//32 for _,_,w in r[4])+len(r[5])//32 for r in rs))
