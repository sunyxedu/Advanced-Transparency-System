"""Replay traffic-chosen code trees and retain addressable original posting-head leaves at every release."""

from bisect import bisect_right
from hashlib import sha256
from io import BytesIO
from struct import pack

from cochange_merkle_map import Session
from ct_semantic_index import varint
from native_reorder_tape import natural,take
from packed_digit_runs import require


class MemoSession(Session):
    """Preserve all existing native operations and charge one true SHA call per unique preimage."""
    def __init__(self,store,cache):
        super().__init__(store=store);self.cache=cache

    def make(self,l,k,v,r):
        expression=l,k,v,r
        if expression not in self.cache:
            ref=super().make(l,k,v,r);self.cache[expression]=ref
        else:
            ref=self.cache[expression];self.creations+=1;self.known[ref]=expression
        return ref


class Store:
    def __init__(self):
        self.words=[None];self.hashes=[sha256(b'').digest()]
        self.leaves={};self.branches={};self.leaf_requests=0;self.join_requests=0

    def leaf(self,key,value):
        self.leaf_requests+=1
        require(type(value) is bytes and len(value)==32,'incorrect posting head')
        pair=key,value
        if pair not in self.leaves:
            i=len(self.words);self.leaves[pair]=i
            self.words.append((0,key,value));self.hashes.append(sha256(b'\0'+key.to_bytes(32,'big')+value).digest())
        return self.leaves[pair]

    def join(self,a,b):
        if not a or not b:return a or b
        self.join_requests+=1
        if (a,b) not in self.branches:
            i=len(self.words);self.branches[a,b]=i
            self.words.append((1,a,b));self.hashes.append(sha256(b'\1'+self.hashes[a]+self.hashes[b]).digest())
        return self.branches[a,b]

    def counts(self):
        return self.leaf_requests,self.join_requests,len(self.leaves),len(self.branches)

    def pack(self,roots):
        live=set();stack=list(roots)
        while stack:
            v=stack.pop()
            if not v or v in live:continue
            live.add(v);tag,a,b=self.words[v]
            if tag:stack.extend((a,b))
        leaves=sorted(i for i in live if not self.words[i][0]);branches=sorted(live-set(leaves))
        mapping={v:i for i,v in enumerate([0,*leaves,*branches])}
        width=max(1,(len(live).bit_length()+7)//8)
        def addr(v):return mapping[v].to_bytes(width,'big')
        out=bytearray(b'TMstore1'+pack('>QQQB',len(leaves),len(branches),len(roots),width))
        for i in leaves:
            _,k,h=self.words[i];out.extend(self.hashes[i]+k.to_bytes(32,'big')+h)
        for i in branches:
            _,a,b=self.words[i];out.extend(self.hashes[i]+addr(a)+addr(b))
        for r in roots:out.extend(addr(r))
        return bytes(out),dict(live_leaves=len(leaves),live_branches=len(branches))


def unpack(data):
    r=BytesIO(data);require(take(r,8)==b'TMstore1','wrong traffic archive')
    get=lambda w:int.from_bytes(take(r,w),'big')
    n,m,states,width=get(8),get(8),get(8),get(1)
    require(1<=width<=8 and n+m<=len(data)//32,'incorrect traffic archive extents')
    nodes=[None];hashes=[sha256(b'').digest()]
    for _ in range(n):
        expected=take(r,32);key=get(32);head=take(r,32)
        require(sha256(b'\0'+key.to_bytes(32,'big')+head).digest()==expected,'incorrect stored posting leaf')
        nodes.append((0,key,head));hashes.append(expected)
    for _ in range(m):
        expected=take(r,32);a=get(width);b=get(width)
        require(0<a<len(nodes) and 0<b<len(nodes) and sha256(b'\1'+hashes[a]+hashes[b]).digest()==expected,
                'incorrect stored internal hash')
        nodes.append((1,a,b));hashes.append(expected)
    roots=[get(width) for _ in range(states)]
    require(all(v<len(nodes) for v in roots) and not r.read(1),'invalid retained roots')
    return nodes,hashes,roots


class Hot:
    def __init__(self,shape,store):
        self.store=store;self.parents=[];self.children=[];self.leaves={};self.value=[]
        def visit(v):
            if type(v) is int:
                require(0<=v<1<<256 and v not in self.leaves,'invalid or duplicated layout key')
                i=len(self.parents);self.leaves[v]=i;child=None
            else:
                require(type(v) is tuple and len(v)==2,'expected a full binary layout')
                a=visit(v[0]);b=visit(v[1]);i=len(self.parents)
                self.parents[a]=self.parents[b]=i;child=(a,b)
            self.children.append(child);self.parents.append(-1);self.value.append(0)
            return i
        self.root=-1 if shape is None else visit(shape)

    def put(self,heads):
        affected=set()
        for k,h in heads:
            v=self.leaves[k];self.value[v]=self.store.leaf(k,h);v=self.parents[v]
            while v>=0 and v not in affected:affected.add(v);v=self.parents[v]
        for v in sorted(affected):
            a,b=self.children[v];self.value[v]=self.store.join(self.value[a],self.value[b])
        return self.value[self.root] if self.root>=0 else 0


class Cold:
    """Append ordinal is birth order, breaking same-release ties by the actual numeric route."""
    def __init__(self,store):
        self.store=store;self.cells={};self.by_key={}

    def put(self,heads):
        touched=set()
        for k,h in heads:
            p=self.by_key.setdefault(k,len(self.by_key))
            self.cells[0,p]=self.store.leaf(k,h);touched.add(p)
        n=len(self.by_key)
        if not n:return 0
        for depth in range(1,(n-1).bit_length()+1):
            touched={p//2 for p in touched}
            for j in touched:self.cells[depth,j]=self.store.join(self.cells.get((depth-1,j*2),0),
                                                                  self.cells.get((depth-1,j*2+1),0))
        return self.cells[(n-1).bit_length(),0]


def pack_book(births,changes):
    keys=sorted(births);ids={k:i for i,k in enumerate(keys)}
    width=max(1,((len(keys)-1).bit_length()+7)//8)
    out=bytearray(b'TMroute1'+pack('>IIB',len(keys),len(changes),width))
    for k in keys:out.extend(k.to_bytes(32,'big')+varint(births[k]))
    for epoch,shape in changes:
        labels=[];bits=[]
        def visit(v):
            bits.append(type(v) is int)
            if type(v) is int:labels.append(v)
            else:visit(v[0]);visit(v[1])
        if shape is not None:visit(shape)
        binary=bytearray((len(bits)+7)//8)
        for i,v in enumerate(bits):
            if v:binary[i//8]|=1<<(i%8)
        out.extend(varint(epoch)+varint(len(labels))+binary)
        for k in labels:out.extend(ids[k].to_bytes(width,'big'))
    return bytes(out)


class Routes:
    def __init__(self,data):
        r=BytesIO(data);require(take(r,8)==b'TMroute1','wrong historical traffic locator')
        total=int.from_bytes(take(r,4),'big');layouts=int.from_bytes(take(r,4),'big');width=take(r,1)[0]
        require(0<width<=8 and total<=len(data)//33,'bad locator extents')
        ks=[];self.born={}
        for _ in range(total):
            k=int.from_bytes(take(r,32),'big');born=natural(r)
            require(born>0 and (not ks or ks[-1]<k),'out-of-order original birth');ks.append(k);self.born[k]=born
        self.epochs=[];self.plans=[]
        for _ in range(layouts):
            epoch,count=natural(r),natural(r)
            require((not self.epochs or self.epochs[-1]<epoch) and count<=total,'invalid traffic reconfiguration')
            nr=max(0,2*count-1);bits=take(r,(nr+7)//8);leaves=[int.from_bytes(take(r,width),'big') for _ in range(count)]
            require(len(set(leaves))==count and all(v<total for v in leaves),'invalid codebook account')
            codes={};j=0;cursor=0
            # An inactive sibling is absent from the published induced binary tree. A minimum
            # birth epoch per static subtree suffices to reconstruct its historical route.
            def walk():
                nonlocal j,cursor
                require(cursor<nr,'truncated codebook');v=cursor;cursor+=1
                if bits[v//8]>>(v%8)&1:
                    require(j<count,'too many codebook leaves');k=ks[leaves[j]];j+=1
                    return self.born[k],k
                a,l=walk();b,h=walk()
                return min(a,b),(a,l,b,h)
            def paths(node,path):
                if type(node) is int:codes[node]=tuple(path);return
                a,l,b,h=node;paths(l,[*path,(0,b)]);paths(h,[*path,(1,a)])
            if count:
                hot_birth,shape=walk();paths(shape,[])
            else:hot_birth=1<<64
            require(cursor==nr and j==count,'unused historical codewords')
            cold=sorted((self.born[k],k) for k in ks if k not in codes)
            self.epochs.append(epoch);self.plans.append((codes,hot_birth,[t for t,_ in cold],{k:i for i,(_,k) in enumerate(cold)}))
        require(self.epochs and self.epochs[0]==1 and not r.read(1),'incomplete historical layout')

    def lookup(self,nodes,roots,epoch,key,edges=None,siblings=None):
        if key not in self.born or self.born[key]>epoch:return None
        codes,start,births,ranks=self.plans[bisect_right(self.epochs,epoch)-1]
        cold=bisect_right(births,epoch);hot=key in codes
        path=[int(not hot)] if start<=epoch and cold else []
        if hot:path.extend(bit for bit,sibling_birth in codes[key] if sibling_birth<=epoch)
        else:
            n=cold;p=ranks[key]
            while n>1:
                split=1<<((n-1).bit_length()-1);right=p>=split;path.append(int(right))
                if right:p-=split;n-=split
                else:n=split
        v=roots[epoch]
        for bit in path:
            tag,a,b=nodes[v];require(tag==1,'wrong historical directory path')
            if edges is not None:edges.add((v,bit))
            if siblings is not None:siblings.append((bit,a if bit else b))
            v=b if bit else a
        tag,k,h=nodes[v];require(tag==0 and k==key,'wrong historical posting endpoint');return h


def verify_point(root,key,head,path):
    h=sha256(b'\0'+key.to_bytes(32,'big')+head).digest()
    for bit,sibling in reversed(path):
        require(bit in (0,1) and len(sibling)==32,'bad historical path word')
        h=sha256(b'\1'+(sibling+h if bit else h+sibling)).digest()
    require(h==root,'different historical posting root')
