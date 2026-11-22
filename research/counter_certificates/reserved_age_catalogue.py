"""Historical omega and current balanced point budgets at their (2,3) additive Pareto corner."""

from functools import lru_cache

from age_biased_catalogue import AgeCatalogue,Geometry as AgeGeometry,Head,Node
from ct_cold_disclosure import TreeHash
from omega_age_catalogue import omega_geometry,omega_length,omega_mass_run
from packed_digit_runs import require
from vindex_history import digest,uint
from weighted_group_dictionary import branch


@lru_cache(maxsize=128)
def eligible(level):
    if level<=1:
        return 0
    k=0
    while omega_length(1<<k)<level:
        k+=1
    return 3*((1<<k)-1)+1


def boundary(n):
    require(uint(n),'invalid native size')
    if not n:
        return 0
    j=n.bit_length()-1
    return min(n,eligible(j+3),eligible(j+2)+8*(n-(1<<j)))


class Geometry:
    def __init__(self,n):
        self.count=n
        self.middle=boundary(n)
        self.prefix=omega_geometry(self.middle)

    def split(self,a,e):
        require(0<=a<a+1<e<=self.count,'invalid reserved native span')
        if a<self.middle<e:
            for k in (min(4,self.middle),min(30,self.middle),self.middle):
                if a<k<e:
                    return k
        if e<=self.middle:
            return self.prefix.split(a,e)
        bit=(a^(e-1)).bit_length()-1
        return ((a>>bit)+1)<<bit

    path=AgeGeometry.path


@lru_cache(maxsize=512)
def reserved_geometry(n):
    return Geometry(n)


def _parent(left,right):
    if left is None or right is None:
        return left or right
    return Node(left.count+right.count,branch(left.count,left.value,right.count,right.value),left,right)


def reserved_root(leaves):
    n=len(leaves)
    layout=reserved_geometry(n)
    def visit(a,e):
        if a+1==e:
            require(digest(leaves[a]),'invalid reserved leaf')
            return leaves[a]
        k=layout.split(a,e)
        return branch(k-a,visit(a,k),e-k,visit(k,e))
    return visit(0,n) if n else TreeHash.empty


class AbsoluteSuffix:
    """Coalesce all current birth, retirement and replacement paths at each absolute binary level."""
    def __init__(self):
        self.levels=[[]]
        self.root=None

    def batch(self,items,old,start,stop,patch):
        n=len(items)
        layer=self.levels[0]
        layer.extend([None]*(n-len(layer)))
        changed=set()
        for i in range(start,min(stop,old)):
            layer[i]=None
            changed.add(i)
        selected=[i for i,h in patch if i>=stop and (layer[i] is None or h!=layer[i].value)]
        for i in [*selected,*range(max(old,stop),n)]:
            layer[i]=Node(1,items[i])
            changed.add(i)
        joins=0
        h=0
        while (1<<h)<n:
            changed={i//2 for i in changed}
            previous=self.levels[h]
            h+=1
            if h==len(self.levels):
                self.levels.append([])
            layer=self.levels[h]
            width=(n+(1<<h)-1)>>h
            layer.extend([None]*(width-len(layer)))
            for i in changed:
                left=previous[2*i]
                right=previous[2*i+1] if 2*i+1<len(previous) else None
                old_node=layer[i]
                if left and right:
                    if old_node is not None and old_node.left is left and old_node.right is right:
                        continue
                    joins+=1
                layer[i]=_parent(left,right)
        self.root=self.levels[h][0] if n else None
        return joins


def _offset_run(start):
    def run(i):
        b,end=omega_mass_run(start+i)
        return b,end-start
    return run


class ReservedCatalogue:
    """One actual source root; every original leaf occurs once. Earlier hashes are supplied by the caller."""
    def __init__(self,leaves=(),*,source_size=0):
        self.items=list(leaves)
        require(uint(source_size) and all(digest(v) for v in self.items),'invalid initial reserved catalogue')
        n=len(self.items)
        stop=boundary(n)
        self.parts=[]
        for a,e in ((0,4),(4,30),(30,stop)):
            self.parts.append(AgeCatalogue(self.items[a:min(e,stop)],source_size=source_size,mass_run=_offset_run(a)))
        self.suffix=AbsoluteSuffix()
        joins=self.suffix.batch(self.items,0,0,stop,())
        self._finish(source_size,stop,joins)

    def _finish(self,size,moved,suffix_joins):
        upper=0
        root=self.suffix.root
        for p in reversed(self.parts):
            if p.root is not None and root is not None:
                upper+=1
            root=_parent(p.root,root)
        self.root=root
        self.head=Head(size,len(self.items),root.value if root else TreeHash.empty)
        prefix_joins=sum(part.last_work['perfect_joins']+part.last_work['tail_joins'] for part in self.parts)
        self.last_work=dict(moved=moved,suffix_joins=suffix_joins,prefix_joins=prefix_joins,top_joins=upper,
                            native_joins=suffix_joins+prefix_joins+upper)

    def publish(self,size,append=(),*,rewrite=()):
        require(uint(size) and size>self.head.size,'non-increasing reserved source cutoff')
        old=len(self.items)
        more=tuple(append)
        patch=tuple(rewrite.items() if hasattr(rewrite,'items') else rewrite)
        require(uint(old+len(more)) and all(digest(v) for v in more) and
                all(uint(i) and i<old and digest(v) for i,v in patch) and len({i for i,_ in patch})==len(patch),
                'invalid reserved original updates')
        self.items.extend(more)
        for i,h in patch:
            self.items[i]=h
        n=len(self.items)
        start,stop=boundary(old),boundary(n)
        require(start<=stop<=start+8*len(more),'reserved boundary moved too far')
        if not more and not patch:
            self.head=Head(size,n,self.head.digest)
            self.last_work=dict(moved=0,suffix_joins=0,prefix_joins=0,top_joins=0,native_joins=0)
            return self.head
        for part,(a,e) in zip(self.parts,((0,4),(4,30),(30,stop)),strict=True):
            previous=max(a,min(start,e))
            following=max(a,min(stop,e))
            part.publish(size,self.items[previous:following],rewrite=((i-a,h) for i,h in patch if a<=i<previous))
        joins=self.suffix.batch(self.items,old,start,stop,patch)
        self._finish(size,stop-start,joins)
        return self.head

    prove=AgeCatalogue.prove
    prove_many=AgeCatalogue.prove_many
