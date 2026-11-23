"""Globally optimize nested bounded frontier rearrangements for a fixed observed Merkle workload."""

from dataclasses import dataclass
from functools import lru_cache


@dataclass(frozen=True,slots=True)
class Layout:
    cost: int
    changes: int
    height: int
    shape: object


def signatures(history,keys):
    masks = dict.fromkeys(keys,0)
    for e,batch in enumerate(history):
        bit = 1<<e
        for k in batch:
            masks[k] |= bit
    return masks


class Optimizer:
    def __init__(self,shape,masks,*,width=4,migration=0,pruned=True,protect_equal=False,births=None):
        if width<2 or migration<0:
            raise ValueError('invalid traffic-tree objective')
        self.width,self.migration,self.pruned = width,migration,pruned
        children,old,unions,born,size,locked = [],[],[],[],[],[]
        def index(tree):
            if type(tree) is int:
                sig = masks[tree]
                first = (sig&-sig).bit_length()-1 if sig else 0
                if births is not None:
                    first = births[tree]
                branch = None
                current = Layout(0,0,0,tree)
                count = 1
                homogeneous = True
            else:
                l,r = map(index,tree)
                branch = l,r
                sig = unions[l]|unions[r]
                first = min(born[l],born[r])
                begin = max(born[l],born[r]) if pruned else 0
                current = Layout(old[l].cost+old[r].cost+(sig>>begin).bit_count(),0,
                                 1+max(old[l].height,old[r].height),tree)
                count = size[l]+size[r]
                homogeneous = locked[l] and locked[r] and unions[l]==unions[r] and born[l]==born[r]
            i = len(children)
            children.append(branch);old.append(current);unions.append(sig);born.append(first)
            size.append(count);locked.append(homogeneous)
            return i
        self.root = index(shape) if shape is not None else None
        self.children,self.old,self.unions,self.born,self.sizes = children,old,unions,born,size
        self.locked = [x and protect_equal for x in locked]
        self.tables = 0
        self.cache = {}
        self.frontiers = {}

    def _cuts(self,v,count):
        key = v,count
        if key not in self.frontiers:
            if count==1:
                cuts = [(v,)]
            elif self.children[v] is None or self.locked[v] or count>self.sizes[v]:
                cuts = []
            else:
                l,r = self.children[v]
                cuts = [a+b for j in range(1,count) for a in self._cuts(l,j) for b in self._cuts(r,count-j)]
            self.frontiers[key] = cuts
        return self.frontiers[key]

    @staticmethod
    def _better(candidate,baseline):
        return baseline is None or (candidate.cost,candidate.changes,candidate.height)<(
                                    baseline.cost,baseline.changes,baseline.height)

    def _best(self,v,h):
        if h is not None:
            if h<0 or h<(self.sizes[v]-1).bit_length():
                return None
            if h>=min(self.sizes[v]-1,(self.width-1)*self.old[v].height):
                h = None
        key = v,h
        if key in self.cache:
            return self.cache[key]
        original = self.old[v]
        answer = original if h is None or original.height<=h else None
        if self.children[v] is not None and not self.locked[v]:
            for j in range(2,min(self.width,self.sizes[v])+1):
                for frontier in self._cuts(v,j):
                    candidate = self._arrange(v,frontier,h)
                    if candidate is not None and self._better(candidate,answer):
                        answer = candidate
        self.cache[key] = answer
        return answer

    def _arrange(self,v,components,h):
        self.tables += 1
        m = 1<<len(components)
        bits = {u:1<<i for i,u in enumerate(components)}
        originals = {}
        def identify(u):
            if u in bits:
                mask = bits[u]
            else:
                left,right = self.children[u]
                mask = identify(left)|identify(right)
            originals[mask] = u
            return mask
        assert identify(v)==m-1
        unions = [0]*m
        births = [0]*m
        for s in range(1,m):
            bit = s&-s
            u = components[bit.bit_length()-1]
            unions[s] = unions[s^bit]|self.unions[u]
            births[s] = min(births[s^bit],self.born[u]) if s!=bit else self.born[u]

        @lru_cache(None)
        def solve(s,remaining):
            bit = s&-s
            if s==bit:
                return self._best(components[bit.bit_length()-1],remaining)
            if remaining is not None and remaining < (s.bit_count()-1).bit_length():
                return None
            old = originals.get(s)
            best = self.old[old] if old is not None and (remaining is None or self.old[old].height<=remaining) else None
            next_height = None if remaining is None else remaining-1
            # Restrict the submask to contain the first component. The objective is orientation-invariant
            # except for native reuse, whose exact original orientation is handled by the unchanged option.
            rest = s^bit
            t = rest
            while t:
                u = s^t
                left,right = solve(u,next_height),solve(t,next_height)
                if left is not None and right is not None:
                    birth = max(births[t],births[u]) if self.pruned else 0
                    score = left.cost+right.cost+(unions[s]>>birth).bit_count()+self.migration
                    changed = left.changes+right.changes+1
                    height = 1+max(left.height,right.height)
                    if best is None or (score,changed,height)<(best.cost,best.changes,best.height):
                        best = Layout(score,changed,height,(left.shape,right.shape))
                t = (t-1)&rest
            return best
        found = solve(m-1,h)
        solve.cache_clear()
        return found

    def best(self,height=None):
        if self.root is None:
            return Layout(0,0,0,None)
        result = self._best(self.root,height)
        if result is None:
            raise ValueError('no admissible tree under the fixed starting hierarchy and height cap')
        return result


def evaluate(shape,masks,*,pruned=True,births=None):
    if shape is None:
        return 0,0,frozenset()
    terms = set()
    def visit(tree):
        if type(tree) is int:
            s = masks[tree]
            b = ((s&-s).bit_length()-1 if s else 0) if births is None else births[tree]
            return s,b,0,0
        x,a,h,c = visit(tree[0]);y,b,j,d = visit(tree[1])
        terms.add(tree)
        cost = ((x|y)>>(max(a,b) if pruned else 0)).bit_count()
        return x|y,min(a,b),1+max(h,j),c+d+cost
    _,_,h,c = visit(shape)
    return c,h,frozenset(terms)
