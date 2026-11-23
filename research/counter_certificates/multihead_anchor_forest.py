"""Price one collective raw-body verification under genuine historical RFC roots and optional payload lists."""

from dataclasses import dataclass
from itertools import chain
from ct_cold_disclosure import TreeHash
from original_anchor_projection import anchor_digest
from packed_digit_runs import require
from rank_page_cover import split_size


def children(v):
    lo,n=v
    m=split_size(n)
    return (lo,m),(lo+m,n-m)


def perfect(v):
    return v[1]&(v[1]-1)==0


@dataclass(frozen=True,slots=True)
class Forest:
    lists: tuple
    ragged: int
    words: tuple
    joins: tuple

    @property
    def cost(self):return len(self.words),len(self.joins)


class Planner:
    def __init__(self,targets,trusted,lists):
        self.targets=frozenset(targets)
        require(len(self.targets)==len(targets),'duplicate raw selection')
        self.trusted=frozenset(v for v in trusted if v[1])
        self.lists=tuple(tuple(vs) for vs in lists)
        sources=set(self.trusted).union(*self.lists)
        require(all(type(lo) is int and type(n) is int and lo>=0 and 0<n and lo+n<1<<64 for lo,n in sources),
                'invalid projected subtree')
        n=max((lo+m for lo,m in sources),default=0)
        require(all(type(p) is int and 0<=p<n for p in self.targets),'unlicensed raw position')
        self.extent=1<<(max(1,n)-1).bit_length()
        ragged=set();perfect_nodes={(p,1) for p in self.targets}
        for v in sources:
            while not perfect(v):
                if v in ragged:break
                ragged.add(v);left,v=children(v);perfect_nodes.add(left)
            if perfect(v):perfect_nodes.add(v)
        self.ragged=sorted(ragged,key=lambda v:-v[1])
        self.branched=set()
        for lo,width in perfect_nodes:
            require(lo%width==0,'unaligned perfect source fragment')
            while width<self.extent:
                width*=2;lo=lo//width*width
                if (lo,width) in self.branched:break
                self.branched.add((lo,width))

    def candidate(self,lists,ragged):
        require(tuple(lists)==tuple(sorted(set(lists))) and all(0<=i<len(self.lists) for i in lists)
                and 0<=ragged<1<<len(self.ragged),'bad raw-source selector')
        wanted=set(chain.from_iterable(self.lists[i] for i in lists))
        joins=[];words=[]
        for i,v in enumerate(self.ragged):
            installed=v in self.trusted
            if ragged>>i&1:
                if not installed and v not in wanted:return None
                joins.append(v);wanted.update(children(v))
            elif v in wanted and not installed:words.append(v)
        decisions={};bad=(float('inf'),float('inf'))
        def visit(v):
            lo,n=v;used=v in wanted;held=v in self.trusted
            if v not in self.branched:
                if n==1 and lo in self.targets:
                    return ((0,0) if used or held else bad,(0,0))
                return ((int(used and not held),0),(int(not held),0))
            l,r=children(v)
            ls,rs=visit(l),visit(r);prices=[];flags=[]
            for parent in (False,True):
                take=bad
                if parent or used or held:
                    take=ls[1][0]+rs[1][0],1+ls[1][1]+rs[1][1]
                omit=ls[0][0]+rs[0][0]+int((parent or used) and not held),ls[0][1]+rs[0][1]
                flags.append(take<omit);prices.append(min(take,omit))
            decisions[v]=flags
            return prices
        root=(0,self.extent)
        minimum,_=visit(root)
        if minimum[0]==float('inf'):return None
        extra_words=len(words);extra_joins=len(joins)
        def collect(v,parent):
            if v in decisions and decisions[v][parent]:
                joins.append(v);opened=True
            else:
                opened=False
                if (parent or v in wanted) and v not in self.trusted and not (v[1]==1 and v[0] in self.targets):
                    words.append(v)
            if v in decisions:
                for child in children(v):collect(child,opened)
        collect(root,False)
        assert minimum==(len(words)-extra_words,len(joins)-extra_joins)
        return Forest(tuple(lists),ragged,tuple(sorted(words)),tuple(sorted(joins,key=lambda v:(v[1],v[0]))))

    def solve(self,*,use_lists=True):
        # Identical operand sets have the same availability effect even when their certified list hashes differ.
        present={}
        for i,items in enumerate(self.lists):
            if items:present.setdefault(frozenset(items),i)
        representatives=sorted(present.values()) if use_lists else []
        best=None
        for mask in range(1<<len(representatives)):
            elected=tuple(i for j,i in enumerate(representatives) if mask>>j&1)
            for flags in self.masks(elected):
                candidate=self.candidate(elected,flags)
                if candidate is None:continue
                key=(*candidate.cost,len(elected),elected,flags)
                if best is None or key<best[0]:best=key,candidate
        require(best is not None,'no authenticated raw opening for all demanded bodies')
        return best[1]

    def masks(self,elected):
        """Only branch at reachable suffix nodes whose expansion could deliver a new child."""
        initial=set(self.trusted).union(*(self.lists[i] for i in elected))
        stack=[(0,initial,0)]
        while stack:
            first,allowed,flags=stack.pop()
            for i in range(first,len(self.ragged)):
                v=self.ragged[i]
                if v not in allowed:continue
                l,r=children(v)
                if v not in self.trusted or l not in self.trusted or r not in self.trusted:
                    stack.append((i+1,allowed|{l,r},flags|(1<<i)))
            yield flags

    def derive(self,plan,bodies,known,extra):
        """Reconstruct literal values; callers MUST check every active list against its binding authority."""
        require(isinstance(plan,Forest) and self.candidate(plan.lists,plan.ragged)==plan,
                'opening forest does not license every original body')
        require(set(bodies)==self.targets and all(type(v) is bytes for v in bodies.values())
                and self.trusted==frozenset(v for v in known if v[1])
                and all(type(h) is bytes and len(h)==32 for h in known.values()),'incorrect original inputs')
        trusted=dict(known)
        if (0,0) in trusted:require(trusted[0,0]==TreeHash.empty,'incorrect genesis')
        require(len(extra)==len(plan.words) and all(type(h) is bytes and len(h)==32 for h in extra),
                'wrong number or width of original siblings')
        vals=dict(zip(plan.words,extra,strict=True));vals.update(trusted)
        def bind(v,h):
            require(v not in trusted or trusted[v]==h,'different original subtree')
            vals[v]=h
        for p,body in bodies.items():bind((p,1),TreeHash.leaf(body))
        for v in plan.joins:
            l,r=children(v);bind(v,TreeHash.join(vals[l],vals[r]))
        return vals

    def verify(self,plan,bodies,known,checks,extra):
        """Known roots must already be authenticated. Every active list checksum is independently held."""
        vals=self.derive(plan,bodies,known,extra)
        for i in plan.lists:
            n,expected=checks[i]
            require(anchor_digest(n,self.lists[i],lambda a,b:vals[a,b])==expected,'wrong original anchor checksum')
