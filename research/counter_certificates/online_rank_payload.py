"""Deamortized per-key payload materialization at old roots with a capped sequence of genuine raw operands."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from math import isqrt
from struct import pack

from ct_cold_disclosure import TreeHash
from linear_belt import Manager
from original_anchor_service import Ref,contiguous,hash_bytes
from packed_digit_runs import require

EMPTY=sha256(b'ORempty1').digest()


@dataclass(slots=True)
class Group:
    ref:Ref
    points:tuple=()
    span:tuple|None=None
    children:tuple=()


def item(points,span,digest):
    require(len(points) in (1,2) and tuple(sorted(set(points)))==points,'invalid ranked group')
    body=bytes([len(points)])+b''.join(pack('>Q',p) for p in points)
    if span is None:body+=b'\0'
    else:
        lo,n=span
        require(0<=lo<=points[0]<=points[-1]<lo+n<1<<64 and len(digest)==32,'unlicensed raw group scope')
        body+=b'\1'+pack('>QQ',lo,n)+digest
    return Group(Ref(points[0],points[-1]+1,len(points),hash_bytes(b'ORgroup1',body)),points,span)


def combine(left,right):
    l,r=left.ref,right.ref
    require(l.high<=r.low,'out-of-order group concatenation')
    return Group(Ref(l.low,r.high,l.count+r.count,hash_bytes(b'ORmerge1',l.wire(),r.wire())),children=(left,right))


class Tail:
    empty=bytes(32)
    def __init__(self):
        self.nodes=[None];self.belt=Manager(self,False,(1<<64)-1)

    def put(self,node):
        h=len(self.nodes);self.nodes.append(node)
        return h.to_bytes(32,'big')

    def get(self,handle):
        return self.nodes[int.from_bytes(handle,'big')]

    def join(self,left,right):
        return self.put(combine(self.get(left),self.get(right)))

    def add(self,node):self.belt.append_leaf(self.put(node))

    def root(self):return self.get(self.belt.root)


def savings(u):
    return max(1,isqrt(u)//4)


class Phase:
    def __init__(self,m,n,points,raw,d):
        self.m=m;self.n=n;self.raw=raw
        self.points=points;self.d=d;self.tail=Tail()
        self.eligible=[];self.chosen=[];self.segments=[]
        self.done=False;self.top=None;self.work=0
        self.process=self.build()

    def build(self):
        m,n=self.m,self.n
        width=(1<<(n-1).bit_length())//(1<<max(0,(m//4).bit_length()-1))
        p=self.points;i=0
        while i+1<m:
            if p[i]//width==p[i+1]//width:
                self.eligible.append(i);i+=2
            else:i+=1
            yield
        require(len(self.eligible)>=self.d,'insufficient short pairs at the frozen cut')
        for j in range(self.d):
            self.chosen.append(self.eligible[j*len(self.eligible)//self.d]);yield
        ragged=None;remaining=n%width
        if remaining and m>isqrt(n):
            lo=n-remaining;pieces=[]
            while remaining:
                w=1<<(remaining.bit_length()-1)
                pieces.append(self.raw.digest(lo,w));lo+=w;remaining-=w;yield
            ragged=pieces.pop()
            while pieces:
                ragged=TreeHash.join(pieces.pop(),ragged);yield
        i=j=0;peaks=[]
        while i<m:
            if j<len(self.chosen) and self.chosen[j]==i:
                pair=(p[i],p[i+1]);lo=p[i]//width*width
                size=min(width,n-lo)
                if size==width:span=(lo,width);h=self.raw.digest(lo,width)
                elif ragged is not None:span=(lo,size);h=ragged
                else:span=h=None
                i+=2;j+=1
            else:
                pair=(p[i],);span=(p[i],1);h=self.raw.digest(*span);i+=1
            node=item(pair,span,h);self.segments.append((pair,span));yield
            level=0
            while level<len(peaks) and peaks[level] is not None:
                node=combine(peaks[level],node);peaks[level]=None;level+=1;yield
            if level==len(peaks):peaks.append(node)
            else:peaks[level]=node
        for part in peaks:
            if part is not None:
                self.top=part if self.top is None else combine(part,self.top);yield
        self.done=True

    def advance(self,quota):
        for _ in range(quota):
            if self.done:break
            next(self.process,None);self.work+=1


class Publisher:
    def __init__(self,raw,discount=savings):
        self.raw=raw;self.discount=discount;self.positions=[]
        self.base=None;self.tail=Tail();self.pending=None
        self.phases=[];self.heads=[None];self.usage=[0];self.work=0;self.peak=0

    def append(self,p):
        require(not self.positions or self.positions[-1]<p,'position does not extend the original key')
        self.positions.append(p);u=len(self.positions)
        singleton=item((p,),(p,1),self.raw.digest(p,1)) if self.base or self.pending else None
        self.tail.add(singleton if self.base else item((p,),None,None))
        step=1
        if self.pending is not None:
            job=self.pending;job.tail.add(singleton)
            old=job.work;job.advance(12);step+=job.work-old
        if u&(u-1)==0:
            if self.pending is not None:
                job=self.pending
                require(job.done and self.pending.m*2==u,'missed frozen-prefix readiness deadline')
                self.base=job;self.tail=job.tail;self.pending=None
            d=self.discount(4*u)
            if 0<d<=u//8:
                self.pending=Phase(u,p+1,self.positions,self.raw,d);self.phases.append(self.pending)
        current=self.tail.root()
        if self.base is not None:
            current=combine(self.base.top,current) if current else self.base.top
        self.heads.append(current)
        used=u-self.base.d if self.base is not None else 0
        require(used<=u-self.discount(u),'published too many source raw operands')
        self.usage.append(used);self.work+=step;self.peak=max(self.peak,step)
        return current.ref


def prove(top,raw,n,lo,hi,latest):
    """The caller supplies the authentic original cut and the issued per-key head."""
    if top is None:return (None,None,[],[],[])
    answer=None
    if latest and lo<hi and top.ref.low<hi:
        x=top
        while x.children:
            l,r=x.children;x=r if r.ref.low<hi else l
        i=bisect_left(x.points,hi)-1
        if i>=0 and x.points[i]>=lo:answer=x.points[i]
    lower=lo if answer is None else answer
    grouped={};bodies=[];vacant={}
    def path(v):
        if lo==hi or v.ref.high<=lower or hi<=v.ref.low:return v.ref.wire()
        if v.children:return [path(x) for x in v.children]
        selected=[p for p in v.points if lower<=p<hi]
        if selected:
            grouped.setdefault(v.span,[]).extend(selected);bodies.extend(raw.rows[p] for p in selected)
        elif v.span is not None:vacant[v.span]=raw.digest(*v.span)
        return [len(v.points),v.points,v.span]
    expression=path(top);siblings=[]
    def opaque(i,m):
        h=raw.digest(i,m);siblings.append(h);return h
    for span,points in grouped.items():
        contiguous(*(span or (0,n)),points,opaque,lambda p:raw.digest(p,1))
    return answer,expression,bodies,siblings,[v for k,v in vacant.items() if k not in grouped]


def verify(held,raw_root,n,lo,hi,latest,wire):
    require(0<=lo<=hi<=n,'bad covered window')
    answer,expr,bodies,extra,missing=wire
    if held is None:
        require(expr is None and answer is None and not bodies and not extra and not missing,'false empty group')
        return ()
    require(answer is None or (latest and type(answer) is int and lo<=answer<hi),'incorrect latest group')
    lower=lo if answer is None else answer
    by_span={};positions=[];vacant={}
    def scan(v):
        if type(v) is bytes:
            r=Ref.parse(v);require(lo==hi or r.high<=lower or hi<=r.low,'hidden temporal group')
            return
        if len(v)==2:
            for child in v:scan(child)
            return
        require(len(v)==3 and v[0] in (1,2) and len(v[1])==v[0],'bad pair proof')
        pts=tuple(v[1]);span=tuple(v[2]) if v[2] is not None else None
        require(all(type(p) is int and 0<=p<n for p in pts) and tuple(sorted(set(pts)))==pts and
                pts[0]<hi and lower<=pts[-1],'invalid position pair')
        if span is not None:
            require(len(span)==2 and all(type(x) is int for x in span) and
                    0<=span[0]<=pts[0]<=pts[-1]<sum(span)<=n,'wrong frozen source interval')
        chosen=[p for p in pts if lower<=p<hi]
        if chosen:by_span.setdefault(span,[]).extend(chosen);positions.extend(chosen)
        elif span is not None:vacant[span]=True
    scan(expr)
    require(len(bodies)==len(positions) and all(type(b) is bytes for b in bodies) and
            all(a<b for a,b in zip(positions,positions[1:])) and
            (not latest or positions==([] if answer is None else [answer])),'incorrect original answer')
    values=dict(zip(positions,map(TreeHash.leaf,bodies),strict=True))
    words=iter(extra);computed={}
    def use(i,m):
        h=next(words,None);require(type(h) is bytes and len(h)==32,'truncated original opening');return h
    for span,ps in by_span.items():
        value=contiguous(*(span or (0,n)),ps,use,values.__getitem__);computed[span]=value
        if span is None:require(value==raw_root,'different original raw fallback')
    require(all(type(x) is bytes and len(x)==32 for x in extra) and next(words,None) is None,'extra original siblings')
    needed=[k for k in vacant if k not in computed]
    require(len(needed)==len(missing) and all(type(h) is bytes and len(h)==32 for h in missing),'bad empty-pair hash')
    computed.update(zip(needed,missing,strict=True))
    def rebuild(v):
        if type(v) is bytes:return Group(Ref.parse(v))
        if len(v)==2:return combine(rebuild(v[0]),rebuild(v[1]))
        span=tuple(v[2]) if v[2] is not None else None
        return item(tuple(v[1]),span,computed.get(span))
    require(rebuild(expr).ref==held,'different original key head')
    return tuple(zip(positions,bodies,strict=True))


class Log:
    """The proof server's historic directories are immutable. Their source authorization is supplied separately."""
    def __init__(self,raw):
        from named_prefix_patricia import Archive,Layout
        self.raw=raw;self.directory=Archive(Layout(0));self.sizes=[0];self.by_key={}
        self.clock={}

    def add(self,n,labels):
        from balance_radix import Head
        from ct_balance_log import route
        start=self.sizes[-1]
        require(0<n-start==len(labels),'incomplete raw frame')
        self.raw.publish(n);changed={}
        for i,names in enumerate(labels,start):
            for name in set(names):
                if name not in self.by_key:
                    self.by_key[name]=Publisher(self.raw);self.clock[name]=[]
                writer=self.by_key[name];top=writer.append(i)
                changed[name]=(name,route(name),Head(top.high,len(writer.positions),hash_bytes(b'ORhead01',top.wire())))
        self.sizes.append(n);epoch=len(self.sizes)-1
        for name in changed:self.clock[name].append((epoch,len(self.by_key[name].positions)))
        return self.directory.append(list(changed.values()))

    def response(self,e,q,cut):
        from bisect import bisect_right
        import external_prefix_caps as caps
        from rfc_catalog_query import consistency_path
        name,pin,_,lo,hi,last=q
        idx=self.clock.get(name,());j=bisect_right(idx,e,key=lambda v:v[0])
        top=self.by_key[name].heads[idx[j-1][1]] if j else None
        packet=prove(top,self.raw,self.sizes[e],lo,hi,last)
        return caps.encode([self.directory.proof(e,name),top.ref.wire() if top else None,packet,
                            consistency_path(cut,pin)])


def read_log(layout,index,n,raw,q,packet):
    import external_prefix_caps as caps
    from named_prefix_patricia import verify as verify_key
    from rfc_catalog_query import verify_consistency
    name,pin,held_raw,lo,hi,last=q
    require(0<=lo<=hi<=pin<=n and type(last) is bool,'invalid independent historical pin')
    path,summary,body,consistency=caps.decode(packet)
    verify_consistency(pin,n,held_raw,raw,tuple(consistency))
    head=verify_key(layout,index,name,path)
    ref=Ref.parse(summary) if summary is not None else None
    require((head is None)==(ref is None) and
            (not ref or (head.posting==hash_bytes(b'ORhead01',ref.wire()) and head.count==ref.count and
                         head.last==ref.high<=n)),'wrong source or per-key publication')
    return verify(ref,raw,n,lo,hi,last,body)
