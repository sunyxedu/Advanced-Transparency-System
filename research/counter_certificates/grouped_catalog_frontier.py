"""A single output-sensitive posting frontier under the very same already accepted grouped roots."""

from compact_manifest_projection import natural
from ct_semantic_index import varint
from external_prefix_caps import decode,encode
from grouped_catalog_control import commitment,group_pins,point_cut
from monotone_graph import Reader
import nested_postings as post
from packed_digit_runs import require


def last_match(group,lo,hi):
    while group.ref.last>=lo and group.ref.first<hi:
        if group.ref.last<hi:
            return group.ref.last
        if group.ref.count==1:
            break
        left,right=group.children
        group=right if right.ref.first<hi else left
    return None


def query(roots,key,lo,hi,*,latest=False,posting_at,external_atoms=False):
    require(type(key) is bytes and 0<=lo<=hi<1<<64,'bad original query')
    if lo==hi:
        return b''
    cut,hits=point_cut(roots,key)
    groups=[posting_at(v) for v in hits]
    candidate=None
    if latest:
        for g in reversed(groups):
            candidate=last_match(g,lo,hi)
            if candidate is not None:
                break
    low=lo if candidate is None else candidate
    kinds,payload=bytearray(),bytearray()
    used=0
    stack=list(reversed(groups))
    while stack:
        g=stack.pop()
        r=g.ref
        if hi<=r.first or r.last<low:
            typ=3 if r.count==1 else 0
            payload.extend(varint(r.first))
            if typ==0:
                payload.extend(varint(r.last-r.first)+varint(r.count))
            payload.extend(r.root)
        elif r.count==1:
            typ=2
            payload.extend(varint(r.first))
            if not external_atoms:
                payload.extend(g.value)
        else:
            typ=1
            l,rr=g.children
            stack.extend((rr,l))
        if not used%4:
            kinds.append(0)
        kinds[-1] |= typ << (2*(used%4))
        used+=1
    return encode([b'GrpCut02' if external_atoms else b'GrpCut01',cut,candidate,used,bytes(kinds),bytes(payload)])


def read(pins,key,lo,hi,wire,*,latest=False,raw_digests=None):
    require(type(key) is bytes and type(latest) is bool and 0<=lo<=hi<1<<64,'bad historical grouped request')
    if lo==hi:
        require(not wire and not raw_digests,'unexpected empty-window witness')
        return []
    tag,cut,p,used,flags,payload=decode(wire)
    external=raw_digests is not None
    require(tag==(b'GrpCut02' if external else b'GrpCut01') and (p is None or latest and type(p) is int and lo<=p<hi)
            and type(used) is int and used>=0 and isinstance(flags,bytes) and len(flags)==(used+3)//4 and
            (not used%4 or not flags[-1]>>(2*(used%4))) and isinstance(payload,bytes),'malformed grouped frontier')
    low=lo if p is None else p
    cur=Reader(payload)
    originals=iter(raw_digests or ())
    offset=0
    output=[]
    previous=-1
    for root in group_pins(pins,key,cut):
        todo,values=[False],[]
        while todo:
            if todo.pop():
                r=values.pop()
                values[-1]=post.join(values[-1],r)
                require(low<=values[-1].last and values[-1].first<hi,'extraneous disjoint branch')
                continue
            require(offset<used,'missing chronological subtree')
            typ=(flags[offset//4]>>(2*(offset%4)))&3
            offset+=1
            if typ==1:
                todo.extend((True,False,False))
            elif typ==2:
                pos=natural(cur)
                require(low<=pos<hi,'irrelevant original leaf')
                hv=next(originals,None) if external else cur.take(32)
                values.append(post.atom(pos,hv))
                output.append((pos,hv))
            else:
                start=natural(cur)
                stop,n=(start+natural(cur),natural(cur)) if typ==0 else (start,1)
                require((n>1 if typ==0 else n==1) and (stop<low or start>=hi),'opaque matching source history')
                ref=post.Ref(start,stop,n,cur.take(32))
                ref.encode()
                values.append(ref)
        require(len(values)==1 and commitment(values[0])==root and previous<values[0].first,'unbound or unordered group peaks')
        previous=values[0].last
    cur.done()
    require(offset==used and next(originals,None) is None and
            (not latest or [i for i,_ in output]==([] if p is None else [p])),'incomplete latest or trailing occurrence evidence')
    return output
