"""Historical run and payload commitments linked to raw RFC subtrees in immutable source frames."""

from bisect import bisect_left,bisect_right
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from struct import pack,unpack

from balance_radix import Head
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from named_prefix_patricia import Archive,Layout,verify as verify_key
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import consistency_path,verify_consistency
from rfc_source_batch import aligned_widths


def hash_bytes(tag,*fields):
    return sha256(tag+b''.join(fields)).digest()


@dataclass(frozen=True,slots=True)
class Ref:
    low:int
    high:int
    count:int
    digest:bytes

    def wire(self):
        return pack('>QQQ32s',self.low,self.high,self.count,self.digest)

    @classmethod
    def parse(cls,raw):
        require(type(raw) is bytes and len(raw)==56,'invalid run reference')
        ref=cls(*unpack('>QQQ32s',raw))
        require(0<ref.count<=ref.high-ref.low,'empty or overlapping run envelope')
        return ref


def leaf_ref(a,b,anchor,h):
    require(0<=a<b<1<<64,'invalid positive run')
    if anchor is None:
        digest=hash_bytes(b'OArun001',pack('>QQ',a,b))
    else:
        lo,size=anchor
        require(0<=lo<=a<b<=lo+size<1<<64 and type(h) is bytes and len(h)==32,'bad original run anchor')
        digest=hash_bytes(b'OArun002',pack('>QQQQ',a,b,lo,size),h)
    return Ref(a,b,1,digest)


def fork_ref(l,r):
    require(l.high<=r.low and l.count==split_size(l.count+r.count),'invalid original range tree')
    return Ref(l.low,r.high,l.count+r.count,hash_bytes(b'OArun003',l.wire(),r.wire()))


class Raw:
    def __init__(self,rows,leaves):
        self.rows=rows;self.leaves=leaves;self.issued=0
        self.values={};self.native=set()

    def digest(self,lo,size):
        s=lo,size
        if s not in self.values:
            split=split_size(size)
            self.values[s]=TreeHash.join(self.digest(lo,split),self.digest(lo+split,size-split))
        return self.values[s]

    def publish(self,n):
        require(self.issued<=n<=len(self.leaves),'invalid raw publication')
        for i in range(self.issued,n):
            self.values[i,1]=self.leaves[i];self.native.add((i,1))
        self.issued=n
        root=self.digest(0,n) if n else TreeHash.empty
        # Only newly available chronological terms must be classified as genuine.
        stack=[(0,n)] if n else []
        while stack:
            s=stack.pop()
            if s in self.native:continue
            self.native.add(s)
            a,b=s
            if b>1:
                split=split_size(b);stack.extend(((a,split),(a+split,b-split)))
        return root


@dataclass(slots=True)
class Run:
    ref:Ref
    anchor:tuple|None = None
    children:tuple = ()


class Sequence:
    def __init__(self):
        self.peaks=[];self.positions=0;self.nodes=0
        self.roots=[];self.dates=[]

    def add(self,leaf):
        level=0;node=leaf;self.nodes+=1
        while level<len(self.peaks) and self.peaks[level] is not None:
            older=self.peaks[level];self.peaks[level]=None
            node=Run(fork_ref(older.ref,node.ref),children=(older,node))
            self.nodes+=1;level+=1
        if level==len(self.peaks):self.peaks.append(node)
        else:self.peaks[level]=node

    def seal(self,e):
        root=None
        for p in self.peaks:
            if p is not None:
                if root is None:root=p
                else:
                    root=Run(fork_ref(p.ref,root.ref),children=(p,root))
                    self.nodes+=1
        self.dates.append(e);self.roots.append(root)
        return Head(root.ref.high,self.positions,hash_bytes(b'OAhead01',root.ref.wire()))

    def at(self,e):
        j=bisect_right(self.dates,e)-1
        return self.roots[j] if j>=0 else None


def runs(points):
    start=last=points[0]
    for p in points[1:]:
        if p!=last+1:
            yield start,last+1
            start=p
        last=p
    yield start,last+1


def tile_parts(start,size,points,price):
    """Tight antichain with minimum price per raw operand and unit cold contour cost on the full group."""
    def visit(lo,n,a,b):
        if a==b:return None,1
        if b-a==n:
            return (price,[(a,b,(lo,n))]),0
        step=split_size(n);mid=bisect_left(points,lo+step,a,b)
        left,x=visit(lo,step,a,mid);right,y=visit(lo+step,n-step,mid,b)
        if left is None:return right,x+y
        if right is None:return left,x+y
        cost=price+x+y
        if cost<=left[0]+right[0]:
            return (cost,[(a,b,(lo,n))]),x+y
        return (left[0]+right[0],left[1]+right[1]),x+y
    result,_=visit(start,size,0,len(points))
    return result[1]


def contiguous(lo,size,subset,opaque,leaf):
    def build(pos,n,left,right):
        if left==right:return opaque(pos,n)
        if n==1:return leaf(pos)
        step=split_size(n)
        k=bisect_left(subset,pos+step,left,right)
        return TreeHash.join(build(pos,step,left,k),build(pos+step,n-step,k,right))
    return build(lo,size,0,len(subset))


class Service:
    def __init__(self,rows,leaves,mode='hybrid',*,price=2):
        self.raw=Raw(rows,leaves);self.mode=mode;self.price=price
        self.directory=Archive(Layout(0));self.keys={};self.sizes=[0];self.raw_roots=[TreeHash.empty]
        self.operands=0;self.run_count=0

    def publish(self,n,events):
        start=self.sizes[-1];require(start<n and len(events)==n-start,'wrong published input extent')
        self.raw_roots.append(self.raw.publish(n));self.sizes.append(n)
        grouped=defaultdict(list)
        for p,names in enumerate(events,start):
            for k in set(names):grouped[k].append(p)
        e=len(self.sizes)-1;patch=[]
        for key,points in sorted(grouped.items()):
            seq=self.keys.setdefault(key,Sequence());seq.positions+=len(points)
            for group,span in self.select(start,n,points):
                digest=self.raw.digest(*span) if span else None
                if span is not None:self.operands+=1
                for a,b in runs(group):
                    seq.add(Run(leaf_ref(a,b,span,digest),span))
                    self.run_count+=1
            patch.append((key,route(key),seq.seal(e)))
        return self.directory.append(patch)

    def select(self,start,end,points):
        if self.mode=='raw':
            yield points,None
        elif self.mode=='rank':
            from rank_window_materialization import fixed_groups
            require(type(self.price) is int and self.price>0,'invalid raw rank materialization fraction')
            budget=len(points)-len(points)//self.price
            for a,b,span in fixed_groups(end,points,budget):
                yield points[a:b],span
        elif self.mode=='leaf':
            for p in points:yield [p],(p,1)
        elif self.mode=='runs':
            for a,b in runs(points):yield range(a,b),(a,b-a)
        elif self.mode in ('hybrid','uniform','uniform-last'):
            a=0
            for width in aligned_widths(start,end):
                b=bisect_left(points,start+width,a)
                if b>a:
                    subset=points[a:b]
                    if self.mode=='hybrid':
                        parts=tile_parts(start,width,subset,self.price)
                    else:
                        from window_anchor_frontier import Windows,choose,hierarchy
                        law=Windows(end,subset,latest=self.mode=='uniform-last')
                        nodes=hierarchy(end,subset,law)
                        _,cover=choose(nodes,binding=self.price*law.total,word=1)
                        parts=[(v.a,v.b,(v.lo,v.size)) for v in cover]
                    for i,j,span in parts:
                        yield subset[i:j],span
                start+=width;a=b
        else:raise ValueError('unknown original anchor policy')

    def reply(self,e,q,source_tree):
        name,_,_,lo,hi,latest=q;n=self.sizes[e]
        path=self.directory.proof(e,name)
        top=self.lookup(e,name,path)
        p=None
        if latest and top and top.ref.low<hi and lo<hi:
            near=top
            while near.children:
                left,right=near.children
                near=right if right.ref.low<hi else left
            candidate=min(near.ref.high,hi)-1
            if candidate>=lo:p=candidate
        a=p if p is not None else lo
        active=defaultdict(list);raws=[];refs=[]
        def open_node(node):
            rr=node.ref
            if lo==hi or rr.high<=a or hi<=rr.low:
                return rr.wire()
            if node.children:return [open_node(ch) for ch in node.children]
            span=node.anchor
            included=range(max(a,rr.low),min(hi,rr.high))
            active[span].extend(included);raws.extend(self.raw.rows[i] for i in included)
            return [rr.low,rr.high,span] if span else [rr.low,rr.high]
        proof=open_node(top) if top else None
        def opaque(i,m):
            refs.append(self.raw.digest(i,m));return refs[-1]
        for span,points in active.items():
            root=span if span is not None else (0,n)
            contiguous(*root,points,opaque,lambda i:self.raw.values[i,1])
        return caps.encode([path,p,proof,raws,refs,list(consistency_path(source_tree,q[1]))])

    def lookup(self,e,name,path):
        seq=self.keys.get(name)
        return seq.at(e) if seq else None


def read(layout,index_root,size,raw_root,q,wire):
    name,pin,pinned,lo,hi,latest=q
    require(all(type(i) is int for i in (lo,hi,pin,size)) and 0<=lo<=hi<=pin<=size and
            type(latest) is bool,'bad query window')
    native,answer,program,bodies,opaque,path=caps.decode(wire)
    require(type(path) is list and type(bodies) is list and type(opaque) is list,'invalid historical proof fields')
    verify_consistency(pin,size,pinned,raw_root,tuple(path))
    head=verify_key(layout,index_root,name,native)
    require(answer is None or (latest and type(answer) is int and lo<=answer<hi),'incorrect last position')
    begin=lo if answer is None else answer
    active=defaultdict(list);positions=[]
    def inventory(row):
        if type(row) is bytes:
            rr=Ref.parse(row)
            require(lo==hi or rr.high<=begin or hi<=rr.low,'concealed overlapping run')
            return
        require(type(row) is list and len(row) in (2,3),'bad run instruction')
        if type(row[0]) is not int:
            require(len(row)==2,'incorrect run fork');inventory(row[0]);inventory(row[1]);return
        a,b=row[:2]
        require(type(b) is int and 0<=a<b<=size and max(a,begin)<min(b,hi),'invalid revealed run')
        span=None
        if len(row)==3:
            require(type(row[2]) is list and len(row[2])==2 and all(type(x) is int for x in row[2]),
                    'bad original span')
            span=tuple(row[2]);i,m=span
            require(0<=i<=a<b<=i+m<=size,'outside certified extent')
        subset=range(max(a,begin),min(b,hi))
        require(len(subset)<=len(bodies)-len(positions),'missing payloads for run')
        active[span].extend(subset);positions.extend(subset)
    if head:inventory(program)
    else:require(program is None,'unexpected key entry')
    require(len(positions)==len(bodies) and all(x<y for x,y in zip(positions,positions[1:]))
            and all(type(v) is bytes for v in bodies),'bad original payload list')
    require(not latest or positions==([] if answer is None else [answer]),'incomplete latest answer')
    values={p:TreeHash.leaf(b) for p,b in zip(positions,bodies,strict=True)}
    expected={};words=iter(opaque)
    def use_word(i,m):
        word=next(words,None)
        require(type(word) is bytes and len(word)==32,'missing original contour')
        return word
    for span,subset in active.items():
        root=span if span is not None else (0,size)
        expected[span]=contiguous(*root,subset,use_word,values.__getitem__)
        if span is None:require(expected[span]==raw_root,'different original payload root')
    require(next(words,None) is None and all(type(v) is bytes and len(v)==32 for v in opaque),
            'noncanonical original complement')
    def rebuild(row):
        if type(row) is bytes:return Ref.parse(row)
        if type(row[0]) is not int:return fork_ref(rebuild(row[0]),rebuild(row[1]))
        span=tuple(row[2]) if len(row)==3 else None
        return leaf_ref(row[0],row[1],span,expected[span])
    if head:
        rr=rebuild(program)
        require(hash_bytes(b'OAhead01',rr.wire())==head.posting and rr.high==head.last and rr.high<=size,
                'different historical position or raw anchor')
    return tuple(zip(positions,bodies,strict=True))
