"""Directly addressable, archived binary/ternary/quaternary native roots with self-describing lookup predicates."""

from collections import Counter
from io import BytesIO
from struct import pack

from balance_radix import Head
from ct_balance_log import route
from ct_semantic_index import varint
from four_slot_layout import Test,ordinary_or_slots,local_plan
from named_prefix_patricia import Layout
from native_reorder_tape import natural,take
from packed_digit_runs import require
import single_posting_merkle as native


class Store:
    def __init__(self,layout):
        self.layout=layout;self.nodes=[None];self.hashes=[native.EMPTY];self.roots=[0]
        self.leaves={};self.forks={};self.calls=Counter()

    def leaf(self,key,head,known_digest=None):
        x=key,head;self.calls[1]+=1
        if x not in self.leaves:
            self.leaves[x]=len(self.nodes);self.nodes.append((None,x))
            self.hashes.append(known_digest if known_digest is not None else native.leaf(key,head).digest)
        return self.leaves[x]

    def fork(self,spec,ids,*,known_digest=None):
        nonzero=[v for v in ids if v]
        if len(nonzero)<2:return nonzero[0] if nonzero else 0
        require(len(nonzero)==len(ids)==spec.arity,'uncanonical empty child')
        expr=spec,tuple(ids);self.calls[len(ids)]+=1
        if expr not in self.forks:
            self.forks[expr]=len(self.nodes);self.nodes.append(expr)
            self.hashes.append(known_digest if known_digest is not None else
                               spec.digest(self.layout,[self.hashes[v] for v in ids]))
        return self.forks[expr]

    def local(self,rule,children):
        children=tuple((m,v) for m,v in children if v)
        if len(children)<2:return children[0][1] if children else 0
        spec,ids=ordinary_or_slots(rule,children);return self.fork(spec,ids)

    def root(self,e):return self.hashes[self.roots[e]]

    def proof(self,e,name):
        return prove(self.layout,self.nodes,self.hashes,self.roots[e],name)

    def packed(self):
        live=set();stack=list(self.roots)
        while stack:
            v=stack.pop()
            if not v or v in live:continue
            live.add(v);s,c=self.nodes[v]
            if s is not None:stack.extend(c)
        leaves=sorted(i for i in live if self.nodes[i][0] is None)
        bands={m:sorted(i for i in live if self.nodes[i][0] is not None and len(self.nodes[i][1])==m) for m in (2,3,4)}
        order=[0,*leaves,*bands[2],*bands[3],*bands[4]];ids={v:i for i,v in enumerate(order)}
        w=max(1,(len(live).bit_length()+7)//8)
        names=sorted({self.nodes[i][1][0] for i in leaves});name_ids={k:i for i,k in enumerate(names)}
        kw=max(1,((len(names)-1).bit_length()+7)//8)
        mw=max(1,(max((self.nodes[i][1][1].last for i in leaves),default=0).bit_length()+7)//8)
        fw=1 if self.layout.prefix==0 else 2;sw={};banks={}
        for m in bands:
            bank=sorted({self.nodes[i][0].wire() for i in bands[m]})
            sw[m]=max(1,((len(bank)-1).bit_length()+7)//8);banks[m]={b:j for j,b in enumerate(bank)}
        out=bytearray(b'QFstore1'+pack('>HQQQQQQBBBB',self.layout.prefix,len(names),len(leaves),len(bands[2]),
            len(bands[3]),len(bands[4]),len(self.roots),w,kw,mw,fw))
        for k in names:out.extend(k.to_bytes(32,'big'))
        for m in bands:
            out.extend(varint(len(banks[m])))
            for b in banks[m]:out.extend(varint(len(b))+b)
        for i in leaves:
            k,h=self.nodes[i][1];out.extend(name_ids[k].to_bytes(kw,'big')+h.last.to_bytes(mw,'big')+
                h.count.to_bytes(mw,'big')+h.posting+self.hashes[i])
        for m,vs in bands.items():
            for i in vs:
                spec,children=self.nodes[i];out.extend(banks[m][spec.wire()].to_bytes(sw[m],'big'))
                for v in children:out.extend(ids[v].to_bytes(w,'big'))
                out.extend(self.hashes[i])
        for r in self.roots:out.extend(ids[r].to_bytes(w,'big'))
        return bytes(out),dict(leaf_records=len(leaves),branch_records={str(m):len(v) for m,v in bands.items()},
            selector_definitions={str(m):len(v) for m,v in banks.items()},address_width=w,auth_count_width=mw)


def prove(layout,nodes,hashes,root,name):
    if not root:return b'QFpath01\0'
    k=route(name);address=layout.address(name,k);path=[];v=root
    while nodes[v][0] is not None:
        spec,children=nodes[v];j=spec.choose(layout,address)
        if j<0:
            tip=b'\x03'+spec.wire()+b''.join(hashes[x] for x in children);break
        path.append((spec,tuple(hashes[x] for i,x in enumerate(children) if i!=j)));v=children[j]
    else:
        actual,h=nodes[v][1];tip=(b'\x01' if actual==k else b'\x02'+actual.to_bytes(32,'big'))+varint(h.last)+varint(h.count)+h.posting
    out=bytearray(b'QFpath01'+tip+varint(len(path)))
    for spec,others in reversed(path):out.extend(spec.wire()+b''.join(others))
    return bytes(out)


def verify(layout,root,name,wire,*,statistics=None):
    k=route(name);addr=layout.address(name,k);r=BytesIO(wire)
    require(take(r,8)==b'QFpath01','wrong native tile proof');typ=take(r,1)[0]
    if not typ:
        require(root==native.EMPTY and not r.read(1),'false empty tile');return None
    sibling_words=0;blocks=0;result=None
    if typ==3:
        s=Test.prefix(r,layout.bits);require(s.choose(layout,addr)<0,'query lies in an active tile slot')
        h=s.digest(layout,[take(r,32) for _ in range(s.arity)]);sibling_words=s.arity;blocks=2+(s.arity==4)
    else:
        require(typ in (1,2),'unknown directory terminal');actual=k if typ==1 else int.from_bytes(take(r,32),'big')
        require(typ==1 or actual!=k,'redundant or false Patricia neighbor')
        head=Head(natural(r),natural(r),take(r,32));h=native.leaf(actual,head).digest;blocks=2
        result=head if actual==k else None
    depth=natural(r);require(depth<=len(wire)//32,'unbounded native sibling path')
    for _ in range(depth):
        s=Test.prefix(r,layout.bits);j=s.choose(layout,addr);require(j>=0,'proof passes an absent source slot')
        children=[h if i==j else take(r,32) for i in range(s.arity)]
        h=s.digest(layout,children);sibling_words+=s.arity-1;blocks+=2+(s.arity==4)
    require(h==root and not r.read(1),'different native historical tile root')
    if statistics is not None:statistics.update(siblings=sibling_words,blocks=blocks,depth=depth+(typ==3))
    return result


def read_geometry(data,magic):
    """Parse the archive tables. The caller supplies its format's branch commitment checks."""
    r=BytesIO(data);require(take(r,8)==magic,'wrong native tile archive');num=lambda n:int.from_bytes(take(r,n),'big')
    layout=Layout(num(2));nk,nl,n2,n3,n4,ne=(num(8) for _ in range(6));w,kw,mw,fw=(num(1) for _ in range(4))
    require(0<w<=8 and 0<kw<=8 and 0<mw<=8 and fw in (1,2) and nk+nl+n2+n3+n4<=len(data)//32,'invalid table extents')
    keys=[num(32) for _ in range(nk)];require(keys==sorted(set(keys)),'incorrect original key dictionary');banks={}
    for m in (2,3,4):
        n=natural(r);bank=[]
        for _ in range(n):
            field=BytesIO(take(r,natural(r)));s=Test.prefix(field,layout.bits)
            require(s.arity==m and not field.read(1),'wrong selector dictionary');bank.append(s)
        banks[m]=bank
    nodes=[None];hashes=[native.EMPTY]
    for _ in range(nl):
        i=num(kw);require(i<len(keys),'invalid original key ID');h=Head(num(mw),num(mw),take(r,32));digest=take(r,32)
        require(native.leaf(keys[i],h).digest==digest,'incorrect original posting leaf');hashes.append(digest);nodes.append((None,(keys[i],h)))
    for m,n in ((2,n2),(3,n3),(4,n4)):
        bank=banks[m];sw=max(1,((len(bank)-1).bit_length()+7)//8)
        for _ in range(n):
            j=num(sw);require(j<len(bank),'invalid local selector ID')
            refs=tuple(num(w) for _ in range(m));require(all(0<i<=nl+n2+n3+n4 for i in refs),'unknown native subtree')
            nodes.append((bank[j],refs));hashes.append(take(r,32))
    roots=[num(w) for _ in range(ne)];require(all(i<len(nodes) for i in roots) and not r.read(1),'wrong native dates')
    out=Store(layout);out.nodes,out.hashes,out.roots=nodes,hashes,roots;return out


def reload(data):
    out=read_geometry(data,b'QFstore1')
    for i,(s,refs) in enumerate(out.nodes[1:],1):
        if s is not None:
            require(s.digest(out.layout,[out.hashes[j] for j in refs])==out.hashes[i],'wrong historical tile hash')
    return out
