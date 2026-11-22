"""Share sorted global-prefix point openings and returned original records across a semantic session."""

from bisect import bisect_left
from compact_snapshot_hash import get_points,put_points
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
import single_successor_index as source
from successor_rank_layout import Shape,multi
from vindex_history import uint


def build(a,qs,raw,*,optimized=False):
    wanted=set()
    anchors=set()
    items=[]
    for k in sorted(qs):
        ps=a.by_key.get(k,())
        answer=set()
        for lo,hi,last in qs[k]:
            x,y=bisect_left(ps,lo),bisect_left(ps,hi)
            answer.update(ps[max(x,y-1) if last else x:y])
        answer=sorted(answer);wanted.update(answer)
        w=source.scope(qs[k],answer)
        bands=[]
        for i,(lo,hi) in enumerate(zip(w.starts,w.ends)):
            if bands and bisect_left(ps,bands[-1][2])==bisect_left(ps,lo):
                bands[-1][2]=hi;bands[-1][0]=i
            else:bands.append([i,lo,hi])
        pieces=[]
        for end,lo,hi in bands:
            packet=a.global_window(k,lo,hi,False,raw)
            _,rank,prior,after,_,_,_=packet
            pieces.append([end,rank,prior,after])
            if a.rows:anchors.add(rank)
        items.append([put_points(answer) if answer else b'',pieces])
    if optimized:
        out=bytearray()
        def hidden(start,n):
            h=a.optimized[1][start,n];out.extend(h);return h
        root=multi(Shape.make(len(a.rows),True),anchors,hidden=hidden,selected=lambda i:a.global_chains[i+1])
        if anchors:assert root==a.optimized[0]
        point_proof=bytes(out)
    else:point_proof=source.multiproof(a.global_tree,anchors)
    return [b'SCmanyG1',items,[raw[p] for p in sorted(wanted)],point_proof]


def read(n,root,qs,packet,size,*,optimized=False):
    tag,table,bodies,path=packet
    require(tag==b'SCmanyG1' and len(table)==len(qs),'bad global window batch')
    keys=sorted(qs);points={}
    for k,(encoded,_) in zip(keys,table,strict=True):
        r=Reader(encoded);points[k]=tuple(get_points(r,n,size)) if encoded else ();r.done()
    ps=sorted({p for row in points.values() for p in row})
    require(len(ps)==len(bodies),'incomplete global value table')
    raw=dict(zip(ps,bodies,strict=True))
    require(all(type(v) is bytes for v in bodies),'invalid returned raw bytes')
    hashed={p:TreeHash.leaf(v) for p,v in raw.items()}
    anchors={};answers={}
    for k,(_,pieces) in zip(keys,table,strict=True):
        q=qs[k];coords=points[k];windows=source.scope(q,coords)
        begin=0
        for end,rank,prior,after in pieces:
            require(uint(end) and begin<=end<len(windows.starts),'undisclosed global band')
            lo,hi=windows.starts[begin],windows.ends[end];begin=end+1
            positions=coords[bisect_left(coords,lo):bisect_left(coords,hi)]
            data=[b'SCglob01',rank,prior,after,list(positions),[raw[p] for p in positions],b'']
            _,digest=source.global_value(n,root,k,lo,hi,False,data,size,raw_hashes=hashed)
            if digest is not None:source.check_point(anchors,rank,digest)
        require(begin==len(windows.starts),'incomplete global time window')
        for lo,hi,last in q:
            a,b=bisect_left(coords,lo),bisect_left(coords,hi)
            answers[k,lo,hi,last]=tuple((p,raw[p]) for p in coords[max(a,b-1) if last else a:b])
    if optimized:
        reader=Reader(path)
        actual=multi(Shape.make(n,True),anchors,hidden=lambda a,w:reader.take(32),selected=anchors.__getitem__)
        reader.done()
        if anchors:require(actual==root,'different optimized global root')
    else:source.check_multi(n,root,anchors,path)
    return answers,dict(points=len(anchors),sibling_hashes=len(path)//32)
