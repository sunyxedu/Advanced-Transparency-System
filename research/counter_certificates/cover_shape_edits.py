"""Authenticate BEedit01 shape metrics and exact static freezes at the original native fragment seam."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size
from sorted_batch_edit import TAG,_ops,_pack_ops
from vindex_history import digest,uint
from weighted_group_dictionary import branch


@dataclass(frozen=True,slots=True)
class Shape:
    count:int
    height:int
    left:int
    right:int
    window:int
    seal:bytes

    @classmethod
    def empty(cls):return EMPTY

    @classmethod
    def leaf(cls):return LEAF

    def check(self):
        require(all(uint(v) for v in (self.count,self.height,self.left,self.right,self.window)) and digest(self.seal),'unbounded shape component')
        if self.count<2:require(self==(LEAF if self.count else EMPTY),'wrong fixed small shape')
        else:require(0<self.left<=self.height<self.count and 0<self.right<=self.height<=self.window<=self.left+self.right,'impossible native tree statistics')

    def encode(self):
        self.check();return pack('>5Q',self.count,self.height,self.left,self.right,self.window)+self.seal

    @classmethod
    def parse(cls,r):
        v=cls(*(r.number(8) for _ in range(5)),r.take(32));v.check();return v

    @classmethod
    def join(cls,a,b):
        require(a.count and b.count and uint(a.count+b.count),'overflowing native shape fork')
        return cls(a.count+b.count,1+max(a.height,b.height),max(1+a.left,b.left),max(a.right,1+b.right),
                   max(1+a.window,1+b.window,a.right+b.left),sha256(b'SHjoin01'+a.encode()+b.encode()).digest())


EMPTY=Shape(0,0,0,0,0,sha256(b'SHempty1').digest())
LEAF=Shape(1,0,0,0,0,sha256(b'SHentry1').digest())


def _view(view,cache,*,collect=False,skip_known=True):
    if hasattr(view,'head'):
        root=view.head.page;count=view.head.count;digest_=view.head.digest
        def cell(pid,a,n):
            while n==1:
                pg=view.page(pid)
                if not pg.level:break
                pid=pg.slots[a];a=0;n=len(view.page(pid).slots)
            return pid,a,n
        def ref(v):return view.summary(*v)
        def children(v):
            pid,a,n=v;require(n>1,'broken native page geometry');w=split_size(n)
            return cell(pid,a,w),cell(pid,a+w,n-w)
        node=cell(root,0,len(view.page(root).slots)) if count else None
    else:
        node=view.root;count=view.count;digest_=view.digest
        def ref(v):return v.count,v.digest
        def children(v):return v.left,v.right
    if not count:
        require(digest_==TreeHash.empty,'different native empty view');return EMPTY,[],[]
    todo=[(False,node)];stack=[];ops=[];leaves=[]
    while todo:
        merge,v=todo.pop()
        if merge:
            n,h=v;b=stack.pop();a=stack.pop();shape=Shape.join(a,b)
            require(shape.count==n,'native page count differs from shape children')
            cache[n,h]=shape;stack.append(shape)
            if collect:ops.append(1)
            continue
        n,h=ref(v);require(uint(n) and n>0 and digest(h),'incorrect native sorted-fragment reference')
        if n==1:
            stack.append(LEAF)
            if collect:ops.append(0);leaves.append(h)
        elif skip_known and not collect and (n,h) in cache:
            stack.append(cache[n,h])
        else:
            a,b=children(v);todo.extend(((True,(n,h)),(False,b),(False,a)))
    require(len(stack)==1 and stack[0].count==count and ref(node)==(count,digest_),'wrong native view end')
    return stack[0],ops,leaves


def describe(view,cache=None):
    """A persistent publisher dictionary lets later snapshots skip every previously described native subtree."""
    return _view(view,{} if cache is None else cache)[0]


def _fragments(r):
    require(r.take(8)==TAG,'incorrect causal BEedit01');m=r.number(4)
    require(m<=(len(r.data)-r.at)//41,'impossible old fragment count');terms=[]
    for _ in range(m):
        tag=r.number(1)
        if tag==0:
            n,h=r.number(8),r.take(32);require(n>0,'empty opaque shape fragment');terms.append((n,h))
        else:
            require(tag==1,'bad old BEedit fragment tag');r.take(72);terms.append((1,None))
    return terms


def _natural(v):
    require(uint(v),'invalid shape dimension');out=bytearray()
    while v>=128:out.append(128+(v&127));v>>=7
    return bytes(out)+bytes([v])


def _read_natural(r):
    val=0
    for i in range(10):
        b=r.number(1);d=b&127
        require(i<9 or b<=1,'oversized shape natural');val|=d<<(7*i)
        if b<128:
            require(i==0 or d!=0,'noncanonical shape natural');return val
    raise ValueError('unfinished shape natural')


def sidecar(view,edit,cache=None):
    if not edit:return b''
    values={} if cache is None else cache;terms=_fragments(Reader(edit));wanted=[v for v in terms if v[0]>1]
    if any(v not in values for v in wanted):
        describe(view,values)
        if any(v not in values for v in wanted):_view(view,values,skip_known=False)
    out=bytearray(b'SHside01')
    for item in wanted:
        require(item in values,'opaque subtree absent from actual old shape');v=values[item]
        for n in (v.height,v.left,v.right,v.window):out.extend(_natural(n))
        out.extend(v.seal)
    return bytes(out)


def _eval(ops,number,width,term,join):
    stack=[];used=0
    for op in ops:
        if op==width:
            require(len(stack)>=2,'native shape stack underflow');b=stack.pop();a=stack.pop();stack.append(join(a,b))
        else:
            require(0<=op<width and used<number,'unexpected shape opcode');stack.append(term(op));used+=1
    require(used==number and len(stack)==int(number>0),'invalid shape expression');return stack[0] if stack else None


def apply(edit,side,old_shape,inserted):
    """The caller verifies this identical `edit` with the native data/guard checker as well."""
    old_shape.check();require(uint(inserted),'unbounded new occurrence count')
    if inserted==0:
        require(not edit and not side,'evidence on an empty edit');return old_shape
    r=Reader(edit);terms=_fragments(r);m=len(terms);require(m<=old_shape.count,'too many old shape fragments')
    w=Reader(side);require(w.take(8)==b'SHside01','wrong shape sidecar');frags=[]
    for n,_ in terms:
        if n==1:v=LEAF
        else:v=Shape(n,*(_read_natural(w) for _ in range(4)),w.take(32));v.check()
        frags.append(v)
    w.done()
    prior=iter(frags)
    def take(it):
        v=next(it,None);require(v is not None,'too many native shape operands');return v
    old=_eval(_ops(r,max(2*m-1,0),1),m,1,lambda op:take(prior),Shape.join) or EMPTY
    require(old==old_shape and next(prior,None) is None,'different committed old shape')
    prior=iter(frags);added=0;total=m+inserted
    def term(op):
        nonlocal added
        if not op:return take(prior)
        added+=1;return LEAF
    new=_eval(_ops(r,2*total-1,2),total,2,term,Shape.join);r.done()
    require(next(prior,None) is None and added==inserted and new.count==old.count+inserted,'different shape operands');return new


def freeze(before_view,after_view):
    _,a,left=_view(before_view,{},collect=True);_,b,right=_view(after_view,{},collect=True)
    require(left==right,'freeze changed ordered native leaf digests');return b'SHfix001'+_pack_ops(a,1)+_pack_ops(b,1)+b''.join(left)


def read_freeze(blob,old_count,old_native_digest,old_shape):
    old_shape.check();require(uint(old_count) and old_count==old_shape.count,'wrong previous freeze count')
    r=Reader(blob);require(r.take(8)==b'SHfix001','incorrect shape freeze');n=max(2*old_count-1,0)
    a=_ops(r,n,1);b=_ops(r,n,1);require(len(r.data)-r.at==old_count*32,'bad frozen occurrence vector')
    leaves=[r.take(32) for _ in range(old_count)];r.done()
    def build(order):
        values=iter(leaves)
        def join(a,b):
            x,l,s=a;y,h,t=b;return x+y,branch(x,l,y,h),Shape.join(s,t)
        return _eval(order,old_count,1,lambda _:(1,next(values),LEAF),join) or (0,TreeHash.empty,EMPTY)
    require(build(a)==(old_count,old_native_digest,old_shape),'different native and shape roots at immutable freeze');return build(b)
