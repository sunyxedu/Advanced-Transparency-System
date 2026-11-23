"""Causal absolute radix-4, dynamically retiled depth pairs, and frozen optimal local arrangements."""

from collections import defaultdict
from dataclasses import dataclass
from four_slot_archive import Store
from four_slot_layout import Test,local_plan,shape
from named_prefix_patricia import Archive,Layout
from packed_digit_runs import require


class Geometry:
    """The existing Patricia updater needs structural splits and child handles, not private binary fork hashes."""
    def __init__(self,layout):
        self.public=layout;self.prefix=layout.prefix;self.bits=layout.bits
        self.address=layout.address;self.side=layout.side

    def fork(self,bit,left,right):
        return b''   # This private topology record is never a published proof node.


class Canonical:
    """The input archive is also the reference binary control. Old subtree identities make transformations incremental."""
    def __init__(self,base,kind,store=None):
        self.base=base;self.kind=kind;self.store=store or Store(getattr(base.layout,'public',base.layout));self.cache={0:0};self.frontiers=0

    def parts(self,v):
        root=self.base.nodes[v];l,r=(self.base.nodes[j] for j in (root.left,root.right))
        bit=root.split
        if self.kind=='binary':return Test(0,bit),((1,root.left),(4,root.right))
        if self.kind=='paired':
            rule=Test(2,bit,l.split if l.head is None else -1,r.split if r.head is None else -1)
            out=[(1,l.left),(2,l.right)] if l.head is None else [(1,root.left)]
            out+=([(4,r.left),(8,r.right)] if r.head is None else [(4,root.right)])
            return rule,out
        require(self.kind=='radix4','unknown canonical arity')
        if bit%2:return Test(0,bit),((1,root.left),(4,root.right))
        out=[]
        for side,(node,j) in enumerate(((l,root.left),(r,root.right))):
            if node.head is None and node.split==bit+1:out.extend(((1<<(2*side),node.left),(1<<(2*side+1),node.right)))
            else:
                sub=self.base.layout.side(node.address,bit+1)
                out.append((1<<(2*side+sub),j))
        return Test(1,bit),out

    def emit(self,v):
        todo=[(v,None)]
        while todo:
            i,pending=todo.pop()
            if i in self.cache:continue
            node=self.base.nodes[i]
            if node.head is not None:
                self.cache[i]=self.store.leaf(node.key,node.head,known_digest=node.digest);continue
            if pending is not None:
                rule,parts=pending
                if rule.kind==0:value=self.store.fork(rule,[self.cache[x] for _,x in parts])
                else:value=self.store.local(rule,[(m,self.cache[x]) for m,x in parts])
                self.cache[i]=value;self.frontiers+=1;continue
            rule,parts=self.parts(i);todo.append((i,(rule,parts)))
            todo.extend((x,None) for _,x in parts if x not in self.cache)
        return self.cache[v]


@dataclass(slots=True)
class Tile:
    rule:Test|None
    children:dict
    plan:object
    mask:int
    birth:int
    key:int|None=None


def fitted(names,activity,layout,mode,preinstalled):
    tree=shape({k:layout.address(v,k) for k,v in names.items()},layout.bits)
    tiles=[];stack=[(tree,False)] if tree is not None else [];roots=[]
    def parts(node):
        first,l,r=node
        a=l[0] if type(l) is tuple else -1;b=r[0] if type(r) is tuple else -1
        children={0:l[1],1:l[2]} if a>=0 else {0:l}
        children.update({2:r[1],3:r[2]} if b>=0 else {2:r})
        return Test(2,first,a,b),children
    while stack:
        node,finish=stack.pop()
        if type(node) is int:
            ts=activity[node];when=0 if preinstalled else (ts&-ts).bit_length()-1
            roots.append(len(tiles));tiles.append(Tile(None,{},None,ts,when,node));continue
        rule,children=parts(node)
        if not finish:
            stack.append((node,True));stack.extend((v,False) for v in reversed(children.values()));continue
        inds=roots[-len(children):];del roots[-len(children):]
        child=dict(zip(children,inds,strict=True));dates={k:tiles[i].mask for k,i in child.items()};born={k:tiles[i].birth for k,i in child.items()}
        op=local_plan(dates,born,mode);m=0
        for w in dates.values():m|=w
        roots.append(len(tiles));tiles.append(Tile(rule,child,op,m,min(born.values())))
    return tiles,(roots[0] if roots else None)


class Frozen:
    def __init__(self,names,activity,layout,mode,*,preinstalled=False,store=None,fallback=None):
        self.layout=layout;self.store=store or Store(layout);self.tiles,self.root=fitted(names,activity,layout,mode,preinstalled)
        if self.root is None:
            self.tiles=[Tile(None,{},None,0,0,None)];self.root=0
        self.parents={};self.current=[0]*len(self.tiles);self.buckets={};self.at={}
        self.fallback=fallback or layout
        require(self.fallback==layout,'a mixed-axis fallback needs a separately bound field label')
        for j,v in enumerate(self.tiles):
            for i in v.children.values():self.parents[i]=j
        self.plan_cost=sum(v.plan.cost for v in self.tiles if v.rule is not None)

    def route(self,name,k):
        if k in self.at:return self.at[k]
        a=self.layout.address(name,k);j=self.root
        while self.tiles[j].rule is not None:
            tile=self.tiles[j];bit=self.layout.side(a,tile.rule.bit);second=tile.rule.right if bit else tile.rule.left
            slot=2*bit+(self.layout.side(a,second) if second>=0 else 0)
            j=tile.children[slot]
        self.at[k]=j;return j

    def append(self,edits):
        bins=defaultdict(list);dirty=set()
        for name,k,h in edits:bins[self.route(name,k)].append((name,k,h))
        for j,rows in bins.items():
            if j not in self.buckets:
                base=Archive(Geometry(self.fallback));self.buckets[j]=(base,Canonical(base,'radix4',self.store))
            base,index=self.buckets[j];base.append(rows);self.current[j]=index.emit(base.roots[-1])
            v=self.parents.get(j)
            while v is not None and v not in dirty:dirty.add(v);v=self.parents.get(v)
        for j in sorted(dirty):
            node=self.tiles[j]
            def realize(plan):
                if not plan.children:return self.current[node.children[plan.mask.bit_length()-1]]
                return self.store.local(node.rule,[(p.mask,realize(p)) for p in plan.children])
            self.current[j]=realize(node.plan)
        self.store.roots.append(self.current[self.root])
