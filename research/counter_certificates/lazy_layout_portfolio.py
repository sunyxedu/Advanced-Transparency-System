"""Causally compute a native hash/name Patricia root using one shared partial-work budget."""

from dataclasses import dataclass

from feature_patricia_archive import Tests
from live_layout_ranges import RangeIndex
from named_prefix_patricia import Archive,Layout,LEXICAL,Node
from packed_digit_runs import require
import single_posting_merkle as native
from ct_balance_log import route


@dataclass(frozen=True,slots=True)
class Region:
    key: tuple
    lo: int
    hi: int
    mid: int
    code: int


class Axis:
    def __init__(self,kind,seed):
        self.kind=kind
        self.layout=Layout(0 if kind==0 else LEXICAL)
        self.index=RangeIndex(seed)
        self.routes={}

    def region(self,summary):
        lo,hi,epoch=summary
        key=self.routes[lo]
        if lo==hi:
            return Region((-1,key,epoch),lo,hi,0,-1)
        depth=(lo^hi).bit_length()
        mid=((lo>>depth)<<(depth))+(1<<(depth-1))
        bit=self.layout.bits-depth
        # A representative's full original 256-bit route and the split identify its genuine prefix.
        code=8192+bit if self.kind==0 else bit
        return Region((self.kind,key,bit,epoch),lo,hi,mid,code)

    def tasks(self,ready):
        root=self.index.tree
        if root is None:
            return None,iter(())
        top=self.region((root.lo,root.hi,root.latest))
        def visit():
            stack=[(top,None)]
            while stack:
                node,children=stack.pop()
                if node.key in ready:
                    continue
                if node.code<0:
                    raise ValueError('missing mandatory original leaf')
                if children is not None:
                    yield node.key,(node.code,*children)
                    continue
                left=self.region(self.index.extrema(node.lo,node.mid-1))
                right=self.region(self.index.extrema(node.mid,node.hi))
                stack.extend(((node,(left.key,right.key)),(right,None),(left,None)))
        return top.key,visit()


class Publisher:
    """Two immutable source interpretations, with distinct native fork domains and shared mandatory leaves."""
    def __init__(self,*,initial=0,eager=False,bias=(1,1)):
        if initial not in (0,1) or len(bias)!=2 or any(type(v) is not int or v<=0 for v in bias):
            raise ValueError('invalid initial publication policy')
        self.axes=Axis(0,113),Axis(1,127)
        self.known={}
        self.heads={}
        self.marked={}
        self.pointers={None:0}
        self.archive=Archive(Tests(8192))
        self.mode=initial
        self.eager=eager
        self.bias=bias
        self.credit={}
        self.dual=0
        self.built_branches=0
        self.marks=0
        self.choices=[]
        self.lower_hashes=0

    def _build(self,key):
        stack=[(key,False)]
        while stack:
            v,finish=stack.pop()
            if v in self.pointers:continue
            code,l,r=self.marked[v]
            if not finish:
                stack.extend(((v,True),(r,False),(l,False)))
                continue
            a,b=self.pointers[l],self.pointers[r]
            archive=self.archive
            h=archive.layout.fork(code,archive.nodes[a].digest,archive.nodes[b].digest)
            self.pointers[v]=archive.put(Node(code,0,h,a,b))
            self.built_branches+=1

    def _missing(self,root):
        stack=[root]
        while stack:
            k=stack.pop()
            if k in self.pointers:continue
            yield k
            _,a,b=self.marked[k]
            stack.extend((b,a))

    def _cheaper(self,roots):
        # Race traversal costs only up to the smaller residual plan, irrespective of another plan's size.
        walks=[self._missing(root) for root in roots]
        while True:
            ended=[next(it,None) is None for it in walks]
            if any(ended):
                return self.mode if all(ended) else ended.index(True)

    def append(self,edits,*,force=None):
        if force is not None and force not in (0,1):
            raise ValueError('incorrect forced comparator')
        epoch=len(self.choices)+1
        changed=set()
        for name,key,head in edits:
            require(key not in changed and (key not in self.known or self.known[key]==name),'ambiguous original change')
            changed.add(key);head.encode()
            if key not in self.known:require(route(name)==key,'incorrect original route')
            else:require(self.heads[key].count<head.count and self.heads[key].last<head.last,
                         'nonadvancing native posting')
        for name,k,h in edits:
            self.known[k]=name;self.heads[k]=h
            v=(-1,k,epoch)
            self.pointers[v]=self.archive.put(Node(self.archive.layout.bits,0,native.leaf(k,h).digest,key=k,head=h))
            self.marked[v]=None
        roots=[];walks=[]
        for axis in self.axes:
            addresses=[]
            for name,k,_ in edits:
                a=axis.layout.address(name,k)
                require(axis.routes.setdefault(a,k)==k,'distinct names share a physical address')
                addresses.append(a)
            axis.index.advance(addresses,epoch)
            root,walk=axis.tasks(self.marked)
            roots.append(root);walks.append(walk)
        if force is not None:
            for k,body in walks[force]:
                self.marked[k]=body
            winner=force
        else:
            missing=[next(it,None) for it in walks]
            # Integral credit units, with side i requiring bias[i] units per native fork.
            # A larger threshold gives the other side a head start. The unweighted recipe uses (1,1).
            while all(v is not None for v in missing):
                amount=min(limit-self.credit.get(v[0],0) for v,limit in zip(missing,self.bias))
                self.dual+=amount
                for j,((k,body),limit) in enumerate(zip(missing,self.bias)):
                    credit=self.credit.get(k,0)+amount
                    if credit==limit:
                        self.credit.pop(k,None)
                        self.marked[k]=body
                        self.marks+=1
                        if self.eager:self._build(k)
                        missing[j]=next(walks[j],None)
                    else:
                        self.credit[k]=credit
            winner=self._cheaper(roots) if not any(missing) else missing.index(None)
        self.mode=winner
        self.choices.append(winner)
        self._build(roots[winner])
        self.archive.roots.append(self.pointers[roots[winner]])
        return self.archive.root(epoch)

    def fork_lower(self):
        # Each paid dual unit must hit some candidate of this epoch; costed vertices have capacity at most max(bias).
        return (self.dual+max(self.bias)-1)//max(self.bias)
