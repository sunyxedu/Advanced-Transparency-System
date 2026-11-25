"""Deterministic AVL joins on whole coordinates or exact keys with real chronological postings."""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from struct import Struct

from catalog_splice_epoch import peak_sizes, untouched
from external_prefix_caps import decode, encode
import nested_postings as posting
from ordered_catalog_receipt import _decode, _encode, digest
from ordered_catalog_splice import coarsest, leaf, parent
from packed_digit_runs import require


REF=Struct('>QQQ32s')


def parse_ref(data):
    require(type(data) is bytes and len(data)==REF.size,'malformed source posting descriptor')
    ref=posting.Ref(*REF.unpack(data))
    require(ref.encode()==data,'invalid source posting descriptor')
    return ref


def commitment(ref):
    return sha256(b'CAT-grouped-native-v1\0'+ref.encode()).digest()


def children(t,read):
    require(t.left is not None and t.right is not None,'missing authenticated AVL operands')
    if read is not None:
        read(t)
    return t.left,t.right


def balance(a,b,read,make):
    diff=a.head.height-b.head.height
    require(abs(diff)<=2,'invalid AVL rotation shape')
    if diff>1:
        l,r=children(a,read)
        if l.head.height>=r.head.height:
            return make(l,make(r,b))
        rl,rr=children(r,read)
        return make(make(l,rl),make(rr,b))
    if diff < -1:
        l,r=children(b,read)
        if r.head.height>=l.head.height:
            return make(make(a,l),r)
        ll,lr=children(l,read)
        return make(make(a,ll),make(lr,r))
    return make(a,b)


def avl_join(a,b,read=None,make=parent):
    if a is None or b is None:
        return b if a is None else a
    if a.head.height>b.head.height+1:
        l,r=children(a,read)
        return balance(l,avl_join(r,b,read,make),read,make)
    if b.head.height>a.head.height+1:
        l,r=children(b,read)
        return balance(avl_join(a,l,read,make),r,read,make)
    return make(a,b)


def split(tree,at,read,make):
    """Return <=at and >at using the root bounds as cheap disjointness certificates."""
    if tree is None or tree.head.hi<=at:
        return tree,None
    if at<tree.head.lo:
        return None,tree
    l,r=children(tree,read)
    if at<r.head.lo:
        x,y=split(l,at,read,make)
        return x,avl_join(y,r,read,make)
    x,y=split(r,at,read,make)
    return avl_join(l,x,read,make),y


def union(a,b,read,make,both=None):
    if a is None or b is None:
        return b if a is None else a
    if a.head.hi<b.head.lo:
        return avl_join(a,b,read,make)
    if b.head.hi<a.head.lo:
        return avl_join(b,a,read,make)
    if a.head.n==b.head.n==1:
        require(both is not None and a.head.lo==b.head.lo,'duplicate complete source coordinate')
        return both(a,b)
    if a.head.n>=b.head.n:
        al,ar=children(a,read)
        bl,br=split(b,al.head.hi,read,make)
    else:
        bl,br=children(b,read)
        al,ar=split(a,bl.head.hi,read,make)
    return avl_join(union(al,bl,read,make,both),union(ar,br,read,make,both),read,make)


def avl_catalog(left,right,read=None,join=parent):
    """A full-coordinate control following the existing native callback contract."""
    return union(left,right,read,join)


def avl_runs(left,right,read=None,join=parent):
    parts=[v for _,v in coarsest(left,right,on_split=read)]
    while len(parts)>1:
        nxt=[avl_join(a,b,read,join) for a,b in zip(parts[::2],parts[1::2])]
        if len(parts)%2:
            nxt.append(parts[-1])
        parts=nxt
    return parts[0] if parts else None


@dataclass(frozen=True)
class Peak:
    span: int
    tree: object


def flattened(node,read):
    stack=[node]
    while stack:
        current=stack.pop()
        if current.head.n==1:
            yield current
        else:
            l,r=children(current,read)
            stack.extend((r,l))


def linear_union(a,b,read,make,both):
    x,y=iter(flattened(a,read)),iter(flattened(b,read))
    l,r=next(x,None),next(y,None)
    rows=[]
    while l is not None and r is not None:
        if l.head.lo<r.head.lo:
            rows.append(l)
            l=next(x,None)
        elif r.head.lo<l.head.lo:
            rows.append(r)
            r=next(y,None)
        else:
            rows.append(both(l,r))
            l,r=next(x,None),next(y,None)
    if l is not None:
        rows.append(l)
        rows.extend(x)
    if r is not None:
        rows.append(r)
        rows.extend(y)
    def build(i,j):
        if j-i==1:
            return rows[i]
        m=(i+j)//2
        return make(build(i,m),build(m,j))
    return build(0,len(rows))


class Work:
    def __init__(self,known,read_ref,stats,pool=None):
        self.known,self.read_ref,self.stats=known,read_ref,stats
        self.pool={} if pool is None else pool

    def record(self,key,operands,create,kind):
        entry=self.pool.get(operands)
        if entry is None:
            v=create()
            hv=commitment(v.ref)
            self.pool[operands]=v,hv
            self.stats[kind+'_evaluated']+=1
        else:
            v,hv=entry
        self.known[hv]=v
        self.stats[kind]+=1
        self.stats['group_bindings']+=1
        self.stats['directory_leaf_hashes']+=1
        return leaf(key,0,hv)

    def source(self,v):
        hit=self.known.get(v.head.body)
        if hit is None:
            hit=self.read_ref(v.head.body)
            self.known[v.head.body]=hit
        return hit

    def combine(self,left,right):
        a,b=self.source(left),self.source(right)
        return self.record(left.head.lo[0],(a.ref,b.ref),lambda:posting.Node.branch(a,b),'posting_joins')

    def atom(self,key,p,value):
        return self.record(key,(p,value),lambda:posting.Node.single(p,value),'posting_atoms')

    def branch(self,a,b):
        self.stats['directory_joins']+=1
        return parent(a,b)


def carry(stack,incoming,work,read,mode,finished=None):
    require(mode in ('avl','median'),'unknown grouped directory control')
    stack=list(stack)
    for v in incoming:
        require(v.head.n==1,'a source occurrence must be indivisible')
        k,p=v.head.lo
        current=work.atom(k,p,v.head.body)
        size=1
        while stack and stack[-1].span==size:
            prev=stack.pop()
            old=current
            fn=union if mode=='avl' else linear_union
            current=fn(prev.tree,current,read,work.branch,work.combine)
            if finished is not None:
                finished(prev.tree,old,current,2*size)
            size*=2
        stack.append(Peak(size,current))
    return stack


class Grouped:
    def __init__(self,mode='avl'):
        self.posts={}
        self.pool={}
        self.mode=mode

    def publish(self,old,incoming,*,finished=None):
        n=sum(p.span for p in old)
        require([p.span for p in old]==peak_sizes(n),'incorrect old temporal spans')
        keep=untouched(n,len(incoming))
        active=old[keep:]
        known,opened={p.tree for p in active},set()
        def access(node):
            if node in known and node not in opened:
                opened.add(node)
                known.update((node.left,node.right))
        stats=Counter()
        disclosed=[]
        def read_old(h):
            g=self.posts[h]
            disclosed.append(g.ref.encode())
            return g
        work=Work({},read_old,stats,self.pool)
        roots=list(old[:keep])+carry(active,incoming,work,access,self.mode,finished)
        self.posts.update(work.known)
        cut=_encode([p.tree for p in active],known-opened) if active else b''
        packet=encode([b'GrpPub01',cut,disclosed]) if cut or disclosed else b''
        stats.update(old_directory_splits=len(opened),old_directory_frontier=len(known)-len(opened),old_posting_refs=len(disclosed))
        return roots,packet,stats


def verify_grouped(n,old_pins,incoming,packet,*,mode='avl',claimed=None):
    sizes=peak_sizes(n)
    require(len(old_pins)==len(sizes),'different previous chronological frontier')
    keep=untouched(n,len(incoming))
    if packet:
        tag,cut,disclosed=decode(packet)
        require(tag==b'GrpPub01' and (cut or disclosed),'wrong grouped merge evidence')
    else:
        cut,disclosed=b'',[]
    if keep<len(sizes):
        decoded=_decode(old_pins[keep:],cut)
        initial=[Peak(s,v) for s,(v,_) in zip(sizes[keep:],decoded,strict=True)]
        require(all(p.tree is not None and 1<=p.tree.head.n<=p.span for p in initial),'invalid grouped old span')
    else:
        require(not cut,'irrelevant old directory')
        initial=[]
    saved=iter(disclosed)
    def read_old(h):
        ref=parse_ref(next(saved,None))
        require(commitment(ref)==h,'wrong prior chronological posting')
        return posting.Node(ref)
    stats=Counter()
    peaks=carry(initial,incoming,Work({},read_old,stats),None,mode)
    require(next(saved,None) is None and sizes[:keep]+[p.span for p in peaks]==peak_sizes(n+len(incoming)),
            'unused or incomplete temporal evidence')
    pins=list(old_pins[:keep])+[digest(p.tree) for p in peaks]
    require(claimed is None or pins==list(claimed),'different newly published grouped roots')
    return pins,stats


def point_cut(roots,key):
    stops,hits=set(),[]
    target=(key,0)
    for tree in roots:
        stack=[tree]
        while stack:
            v=stack.pop()
            h=v.head
            if h.hi<target or target<h.lo:
                stops.add(v)
            elif h.n==1:
                require(h.lo==target,'invalid local group')
                stops.add(v)
                hits.append(v)
            else:
                stack.extend((v.right,v.left))
    return (_encode(roots,stops) if roots else b''),hits


def query_packet(roots,key,lo,hi,*,latest=False,posting_at):
    require(type(key) is bytes and 0<=lo<=hi<1<<64,'invalid grouped window')
    if lo==hi:
        return b''
    cut,hits=point_cut(roots,key)
    groups=tuple(posting_at(v) for v in hits)
    tape=posting.prove(groups,lo,hi,latest)
    # A branch is two complete public summaries. An unframed leaf is exactly 32 bytes.
    wire=[x if type(x) is bytes else x[0].encode()+x[1].encode() for x in tape]
    return encode([b'GrpQry01',cut,[g.ref.encode() for g in groups],wire])


def read_query(pins,key,lo,hi,packet,*,latest=False):
    require(type(key) is bytes and 0<=lo<=hi<1<<64 and type(latest) is bool,'invalid grouped window')
    if lo==hi:
        require(not packet,'unexpected evidence for an empty grouped range')
        return []
    tag,cut,headers,tape=decode(packet)
    require(tag==b'GrpQry01' and type(headers) is list and type(tape) is list,'wrong original group proof')
    it=iter(headers)
    roots=[]
    for h in group_pins(pins,key,cut):
        ref=parse_ref(next(it,None))
        require(commitment(ref)==h,'different source key posting')
        roots.append(ref)
    require(next(it,None) is None,'unexpected source group')
    require(all(type(t) is bytes and len(t) in (32,2*REF.size) for t in tape),'malformed posting branch')
    proof=tuple(t if len(t)==32 else (parse_ref(t[:REF.size]),parse_ref(t[REF.size:])) for t in tape)
    return list(posting.read(tuple(roots),lo,hi,latest,proof))


def group_pins(pins,key,cut):
    decoded=_decode(pins,cut) if pins else ()
    require(pins or not cut,'unrequested empty-tree cut')
    for _,pieces in decoded:
        for v in pieces:
            if v.head.lo<=(key,0)<=v.head.hi:
                require(v.head.n==1 and v.head.lo==(key,0),'unopened potential source group')
                yield v.head.body
