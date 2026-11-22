"""Use the three frequency-sensitive original trees through one held native root catalog."""

from collections import defaultdict
from struct import pack

from compact_snapshot_hash import compact,reconstruct_compact
from covering_history import _paths
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from snapshot_hash_archive import Head,Page,validate
from vindex_history import digest


def outer_leaf(size,count,color,h):
    return TreeHash.leaf(b'FKroot01'+bytes([color])+pack('>QQ',size,count)+h)


def catalog(size,count,roots):
    cells=[outer_leaf(size,count,c,h) for c,h in enumerate(roots)]
    left=TreeHash.join(cells[0],cells[1])
    return TreeHash.join(left,cells[2])


def _route(colors):
    if not colors:
        return b''
    if len(set(colors))==1:
        return bytes([colors[0]])
    out=bytearray(1+(len(colors)+3)//4)
    out[0]=3
    for j,c in enumerate(colors):
        out[1+j//4]|=c<<(2*(j%4))
    return bytes(out)


def _unroute(wire,n):
    require(type(wire) is bytes,'invalid native color routing')
    if n==0:
        require(not wire,'unused native color routing')
        return []
    require(bool(wire),'missing native color routing')
    if wire[0]<3:
        require(len(wire)==1,'unused fixed routing bytes')
        return [wire[0]]*n
    require(wire[0]==3 and len(wire)==1+(n+3)//4,'incorrect native color table')
    colors=[(wire[1+i//4]>>(2*(i%4)))&3 for i in range(n)]
    require(all(c<3 for c in colors) and _route(colors)==wire,'noncanonical native colors')
    return colors


def _group(questions,routing):
    keys=sorted({k for k,lo,hi,last in questions if lo<hi})
    colors=dict(zip(keys,_unroute(routing,len(keys)),strict=True))
    groups=defaultdict(list)
    for i,(k,lo,hi,_) in enumerate(questions):
        if lo<hi:
            groups[colors[k]].append(i)
    return groups


def build(family,size,questions,raw,*,one=None,held_roots=False):
    keys=sorted({k for k,l,h,last in questions if l<h})
    route=_route([family.color(k) if one is None else one for k in keys])
    groups=_group(questions,route)
    wanted=sorted(groups)
    inner=[]
    hidden=joins=0
    for color in wanted:
        layout=family.layouts[color]
        q=[questions[j] for j in groups[color]]
        head=Head(size,layout.count,layout.digest,None)
        plain=layout.prove(q,raw)
        hidden+=sum(isinstance(t,list) and t[0]==0 for t in plain[1])
        joins+=sum(t==2 for t in plain[1])
        inner.append(compact(head,q,plain))
    siblings=[]
    roots=[l.digest for l in family.layouts]
    cells=[outer_leaf(size,family.layouts[0].count,c,h) for c,h in enumerate(roots)]
    def value(i,n,selected):
        v=cells[i] if n==1 else TreeHash.join(cells[i],cells[i+1])
        if not selected:
            siblings.append(v)
        return v
    if wanted and not held_roots:
        _paths(3,wanted,value)
    return [b'FKheld01' if held_roots else b'FKmenu01',route,b''.join(siblings),inner],dict(
        native_hidden=hidden,native_joins=joins,catalog_hidden=len(siblings),routing_bytes=len(route),
        root_count=len(wanted),catalog_joins=(len(wanted)+len(siblings)-1 if wanted and not held_roots else 0))


def read(size,count,authority,questions,packet,*,held_roots=False):
    require(type(packet) is list and len(packet)==4 and packet[0]==(b'FKheld01' if held_roots else b'FKmenu01'),
            'different frequency range grammar')
    for q in questions:
        validate(*q,size)
    groups=_group(questions,packet[1])
    wanted=sorted(groups)
    require(type(packet[3]) is list and len(packet[3])==len(wanted),'missing or extra colored native proofs')
    out=[()]*len(questions)
    roots={}
    head=Head(size,count,TreeHash.empty,None)
    for color,body in zip(wanted,packet[3],strict=True):
        keys=groups[color]
        h,answers=reconstruct_compact(head,[questions[j] for j in keys],body)
        require(digest(h),'nonempty window did not open its source tree')
        roots[color]=h
        for j,value in zip(keys,answers,strict=True):
            out[j]=value
    siblings=Reader(packet[2])
    if held_roots:
        require(all(h==authority[c] for c,h in roots.items()),'different held original layout')
    elif wanted:
        value=_paths(3,wanted,lambda i,n,selected:
                     outer_leaf(size,count,i,roots[i]) if selected else siblings.take(32))
        require(value==authority,'different original frequency catalog')
    siblings.done()
    return tuple(out)


class OriginalLayoutView:
    """Expose the native ordered expression for an independent same-sequence rebracketing proof."""
    def __init__(self,layout,size,archive):
        self.layout=layout
        self.archive=archive
        self.head=Head(size,layout.count,layout.digest,layout.root)

    def page(self,node):
        if node.left is None:
            return Page(0,(self.layout.keys[node.first],))
        return Page(1,(node.left,node.right),(self.layout.keys[node.right.first],))

    @staticmethod
    def summary(node,a=0,n=None):
        if n==1 and node.left is not None:
            node=(node.left,node.right)[a]
        return node.count,node.digest
