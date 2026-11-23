"""Select jointly opened original columns that determine the entire binary matrix from its two margins."""

from collections import defaultdict
from dataclasses import dataclass

from manifest_cover_plan import _maxflow
from packed_digit_runs import require
from rank_page_cover import split_size


def inside(left,right):
    return left & ~right == 0


def grouped(columns):
    types=defaultdict(list)
    for p,c in enumerate(columns):
        require(type(c)is int and c>=0,'invalid original membership set')
        types[c].append(p)
    return sorted(types,key=lambda c:(c.bit_count(),c)),types


def decode(degrees,fanout,opened):
    n=len(fanout);d=len(degrees)
    require(all(type(v)is int and 0<=v<=n for v in degrees) and
            all(type(c)is int and 0<=c<=d for c in fanout),'invalid source margins')
    rest=list(degrees);output=[None]*n
    for p,col in opened.items():
        require(type(p)is int and 0<=p<n and type(col)is int and 0<=col<1<<d and
                col.bit_count()==fanout[p],'opened column differs from its original fanout')
        output[p]=col
        while col:
            bit=col&-col;rest[bit.bit_length()-1]-=1;col^=bit
    unknown=sorted((p for p,col in enumerate(output) if col is None),key=lambda p:(-fanout[p],p))
    require(all(0<=r<=len(unknown) for r in rest),'impossible residual source row count')
    ends=[0]*(len(unknown)+1);active=0
    for row,r in enumerate(rest):
        if r:
            ends[r]|=1<<row;active|=1<<row
    for j,p in enumerate(unknown):
        active&=~ends[j];require(active.bit_count()==fanout[p],'uncertified or ambiguous residual matrix')
        output[p]=active
    return tuple(output)


def independent(columns,weights):
    require(len(columns)==len(weights) and all(type(w)is int and w>=0 for w in weights),'invalid separate prices')
    ordered,types=grouped(columns);cost={};previous={}
    for i,key in enumerate(ordered):
        parent=max((v for v in ordered[:i] if inside(v,key)),key=cost.get,default=None)
        cost[key]=sum(weights[p] for p in types[key])+(cost[parent] if parent is not None else 0)
        previous[key]=parent
    key=max(ordered,key=cost.get,default=None);hidden=set()
    while key is not None:
        hidden.update(types[key]);key=previous[key]
    return frozenset(set(range(len(columns)))-hidden)


class Tree:
    def __init__(self,n):
        require(type(n)is int and n>=0,'expected a valid original RFC tree size')
        self.n=n;self.children=[]
        def build(lo,width):
            if width==1:return lo
            w=split_size(width);a=build(lo,w);b=build(lo+w,width-w)
            self.children.append((a,b))
            return n+len(self.children)-1
        self.root=build(0,n) if n else None

    def frontier(self,opened):
        if not opened:return 0
        hit=[p in opened for p in range(self.n)]
        for a,b in self.children:hit.append(hit[a] or hit[b])
        return sum(hit[self.n:])+1-len(opened)

    def price(self,opened,weights,digest_bytes):
        return sum(weights[p] for p in opened)+digest_bytes*self.frontier(opened)


def conflicts(types):
    for i,a in enumerate(types):
        for j in range(i):
            if not inside(types[j],a):yield j,i


def exact(columns,weights,b,*,limit=200000):
    """Enumerate maximal hidden type chains at nondecreasing prices, with an explicit search bound."""
    require(len(columns)==len(weights) and type(b)is int and b>0 and all(type(w)is int and w>=b for w in weights),
            'whole-type enumeration requires nondecreasing cost when opening a column')
    if not columns:return 0,frozenset(),1
    keys,types=grouped(columns);tree=Tree(len(columns));all_leaves=frozenset(range(tree.n))
    best=(sum(weights),all_leaves);visits=0
    # A path of immediate inclusions from a minimal to a maximal type is exactly a maximal chain.
    pred=[];children=[[] for _ in keys];stack=[]
    raw_masks=[sum(1<<p for p in types[k]) for k in keys]
    for j,k in enumerate(keys):
        p=sum(1<<i for i in range(j) if inside(keys[i],k));pred.append(p)
        if not p:stack.append((j,raw_masks[j]))
        while p:
            i=p.bit_length()-1;children[i].append(j);p&=~(1<<i|pred[i])
    while stack:
        j,hidden=stack.pop()
        if children[j]:
            stack.extend((i,hidden|raw_masks[i]) for i in children[j])
            continue
        visits+=1;require(visits<=limit,'maximal type-chain enumeration limit')
        opened=frozenset(p for p in all_leaves if hidden>>p&1==0);price=tree.price(opened,weights,b)
        if price<best[0]:best=(price,opened)
    return *best,visits


@dataclass(frozen=True)
class Rounded:
    opened:frozenset
    price:int
    twice_lower:int
    arcs:int
    variables:int


def half_cover(columns,weights,b):
    """One integral s–t flow gives a checkable half-integral lower bound and a factor-two original-RFC plan."""
    n=len(columns);require(n==len(weights) and type(b)is int and b>0 and all(type(w)is int and w>=0 for w in weights),
                           'invalid original byte tariff')
    if not n:return Rounded(frozenset(),0,0,0,0)
    tree=Tree(n);types,positions=grouped(columns)
    prices=[w-b for w in weights]+[b]*len(tree.children);prices[tree.root]+=b
    type_start=len(prices);prices.extend([0]*len(types))
    # Each pair (u,v) declares X_u <= X_v. One type variable is the minimum across all its occurrences.
    implications=[(child,n+i) for i,children in enumerate(tree.children) for child in children]
    for i,k in enumerate(types):implications.extend((type_start+i,p) for p in positions[k])
    positive=lambda i:2+2*i
    negative=lambda i:3+2*i
    infinity=1+sum(abs(w) for w in prices);arcs=[];offset=0
    for i,w in enumerate(prices):
        for v,c in ((positive(i),w),(negative(i),-w)):
            if c>0:arcs.append((v,1,c))
            if c<0:arcs.append((0,v,-c));offset-=c
    for u,v in implications:
        arcs.extend(((positive(u),positive(v),infinity),(negative(v),negative(u),infinity)))
    for i,j in conflicts(types):
        a=type_start+i;z=type_start+j
        arcs.extend(((negative(a),positive(z),infinity),(negative(z),positive(a),infinity)))
    vertices=2+2*len(prices);flow,source,amounts=_maxflow(vertices,arcs)
    balance=[0]*vertices;cut=0
    for (u,v,capacity),sent in zip(arcs,amounts,strict=True):
        require(0<=sent<=capacity,'invalid cut-flow certificate')
        balance[u]-=sent;balance[v]+=sent
        if u in source and v not in source:cut+=capacity
    require(balance==[-flow,flow,*([0]*(vertices-2))] and cut==flow,'unverified root selection lower bound')
    levels=[int(positive(i) in source)+int(negative(i) not in source) for i in range(n)]
    opens=frozenset(i for i,x in enumerate(levels) if x>=1);full=frozenset(i for i,x in enumerate(levels) if x==2)
    twice=sum(prices)+flow-offset;price=tree.price(opens,weights,b)
    require(twice==price+tree.price(full,weights,b),'physical RFC frontier differs from half-integral cut')
    return Rounded(opens,price,twice,len(arcs),len(prices))
