"""Compute exact calendar marginals from historical Patricia depths and recent common prefixes."""

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass

from packed_digit_runs import require
from trace_publication import solve_changes


@dataclass(frozen=True,slots=True)
class Birth:
    time: int
    weight: int
    left: object
    right: object
    height: int
    total: int


def height(v):
    return v.height if v else 0


def total(v):
    return v.total if v else 0


def node(time,weight,left,right):
    return Birth(time,weight,left,right,1+max(height(left),height(right)),weight+total(left)+total(right))


def rotate_left(v):
    r=v.right
    return node(r.time,r.weight,node(v.time,v.weight,v.left,r.left),r.right)


def rotate_right(v):
    l=v.left
    return node(l.time,l.weight,l.left,node(v.time,v.weight,l.right,v.right))


def insert(v,time,weight):
    if v is None:
        return node(time,weight,None,None)
    if time==v.time:
        return node(time,v.weight+weight,v.left,v.right)
    if time<v.time:
        l=insert(v.left,time,weight)
        if height(l)>height(v.right)+1:
            if height(l.right)>height(l.left):
                l=rotate_left(l)
            return rotate_right(node(v.time,v.weight,l,v.right))
        return node(v.time,v.weight,l,v.right)
    r=insert(v.right,time,weight)
    if height(r)>height(v.left)+1:
        if height(r.left)>height(r.right):
            r=rotate_right(r)
        return rotate_left(node(v.time,v.weight,v.left,r))
    return node(v.time,v.weight,v.left,r)


def before(v,time):
    weight=0
    while v is not None:
        if time<=v.time:
            v=v.left
        else:
            weight+=v.weight+total(v.left)
            v=v.right
    return weight


class BirthDepth:
    def __init__(self,index,weights):
        self.paths=[]
        for i,(t,w) in enumerate(zip(index.birth,weights)):
            parent=index.parent[i]
            prior=None if parent is None else self.paths[parent]
            self.paths.append(insert(prior,t,w) if w else prior)

    def query(self,v,time):
        return before(self.paths[v],time)


class PackedDepth:
    """Partition the binary tree into word-sized pieces; retain one local ancestor mask per vertex."""

    def __init__(self,index,weights):
        n=len(weights)
        cutoff=max(1,max(index.level,default=0)//2)
        remaining=[1]*n
        anchor=[False]*n
        for v in reversed(range(n)):
            p=index.parent[v]
            if p is None or remaining[v]>=cutoff:
                anchor[v]=True
            else:
                remaining[p]+=remaining[v]
        groups=[]
        self.owners=[]
        for v,p in enumerate(index.parent):
            if anchor[v]:
                owner=len(groups)
                groups.append([])
            else:
                owner=self.owners[p]
            self.owners.append(owner)
            groups[owner].append(v)
        self.headers=[]
        self.masks=[0]*n
        for group in groups:
            root=group[0]
            above=[]
            p=index.parent[root]
            while p is not None:
                above.append((index.birth[p],weights[p]))
                p=index.parent[p]
            above.sort()
            times=[]
            sums=[0]
            for t,w in above:
                times.append(t)
                sums.append(sums[-1]+w)
            local_times=[]
            planes={}
            for rank,v in enumerate(sorted(group,key=index.birth.__getitem__)):
                bit=1 << rank
                local_times.append(index.birth[v])
                self.masks[v]=bit
                w=weights[v]
                if w:
                    planes[w]=planes.get(w,0)|bit
            for v in group[1:]:
                self.masks[v]|=self.masks[index.parent[v]]
            self.headers.append((times,sums,local_times,tuple(planes.items())))

    def query(self,v,time):
        above,sums,times,planes=self.headers[self.owners[v]]
        weight=sums[bisect_left(above,time)]
        eligible=self.masks[v] & ((1 << bisect_left(times,time))-1)
        for w,mask in planes:
            weight+=w*(mask & eligible).bit_count()
        return weight


class GapMinimum:
    """Static range minima in linear space and constant word operations."""

    def __init__(self,values):
        self.values=values
        self.width=max(1,len(values).bit_length())
        self.masks=[]
        minima=[]
        for base in range(0,len(values),self.width):
            stack=0
            block=values[base:base+self.width]
            for j,value in enumerate(block):
                while stack and values[base+stack.bit_length()-1]>=value:
                    stack^=1 << (stack.bit_length()-1)
                stack|=1 << j
                self.masks.append(stack)
            minima.append(min(block))
        self.table=[minima]
        stride=1
        while 2*stride<=len(minima):
            old=self.table[-1]
            self.table.append([min(old[i],old[i+stride]) for i in range(len(old)-stride)])
            stride*=2

    def inside(self,low,high):
        mask=self.masks[high] & (-1 << (low%self.width))
        index=(high//self.width)*self.width+(mask & -mask).bit_length()-1
        return self.values[index]

    def between(self,low,high):
        """Return the minimum in the nonempty half-open interval."""
        last=high-1
        left,right=low//self.width,last//self.width
        if left==right:
            return self.inside(low,last)
        result=min(self.inside(low,(left+1)*self.width-1),self.inside(right*self.width,last))
        count=right-left-1
        if count:
            level=count.bit_length()-1
            row=self.table[level]
            result=min(result,row[left+1],row[right-(1 << level)])
        return result


class Recent:
    """Range maximum of occurrence times over just the two overlapping row blocks."""

    def __init__(self,keys):
        self.keys=keys
        self.size=1 << (max(1,len(keys))-1).bit_length()
        self.tree=[None]*(2*self.size)
        self.clock=0

    def add(self,key,row):
        index=self.size+bisect_left(self.keys,key)
        self.clock+=1
        value=self.clock,row,key
        while index:
            self.tree[index]=value
            index//=2

    def range(self,low,high):
        left=self.size+bisect_left(self.keys,low)
        right=self.size+bisect_left(self.keys,high)
        best=None
        while left<right:
            if left & 1:
                v=self.tree[left]
                if v is not None and (best is None or v>best):
                    best=v
                left+=1
            if right & 1:
                right-=1
                v=self.tree[right]
                if v is not None and (best is None or v>best):
                    best=v
            left//=2
            right//=2
        return best


class Calendar:
    def __init__(self,index,weights,*,depth_backend="auto"):
        require(len(weights)==len(index.parent) and all(type(w) is int and w>=0 for w in weights),
                "invalid Patricia object prices")
        self.index=index
        require(depth_backend in ("auto","packed","ordered"),"unknown birth depth index")
        if depth_backend=="auto":
            width=max(index.level,default=1)
            depth_backend="packed" if len(set(weights))<=width.bit_length() else "ordered"
        self.depths=(PackedDepth if depth_backend=="packed" else BirthDepth)(index,weights)
        self.born=Counter()
        for t,w in zip(index.birth,weights):
            self.born[t]+=w
        self.ranks={k:i for i,k in enumerate(sorted(index.leaves))}
        self.gaps=GapMinimum([(index.level[v],v) for v in index.gaps])

    def depth(self,key,time):
        return self.depths.query(self.index.leaves[key],time)

    def shared_depth(self,x,y,time):
        a,b=self.ranks[x],self.ranks[y]
        _,v=self.gaps.between(min(a,b),max(a,b))
        return self.depths.query(v,time)

    def changes(self,records,start,stop,gap,*,floors=None,stats=None):
        require(0<=start<=stop<=len(records) and gap>=1,"invalid original calendar window")
        if floors is not None:
            require(len(floors)==stop-start,"missing feasibility bounds")
        for block in range(start,stop,gap):
            warm=max(start,block-gap)
            end=min(stop,block+gap)
            recent=Recent(sorted({k for i in range(warm,end) for k in records[i]}))
            for i in range(warm,block):
                for k in records[i]:
                    recent.add(k,i)
            for i in range(block,end):
                relative=i-start
                floor=start+max(0,relative-gap+1) if floors is None else start+floors[relative]
                row=Counter()
                row[0]=self.born[i]
                for x in records[i]:
                    end_depth=self.depth(x,i)
                    covered=0
                    previous=recent.tree[1]
                    while previous is not None and previous[1]>=floor:
                        _,at,y=previous
                        shared=end_depth if y==x else self.shared_depth(x,y,i)
                        if at<i and shared>covered:
                            row[at-start+1]+=shared-covered
                        covered=shared
                        if stats is not None:
                            stats["prefix_records"]+=1
                        if x==y:
                            break
                        shift=(x^y).bit_length()-1
                        begin=(x >> shift) << shift
                        previous=recent.range(begin,begin+(1 << shift))
                    row[0]+=end_depth-covered
                    recent.add(x,i)
                result=[(j,w) for j,w in row.items() if w]
                if stats is not None:
                    stats["suffix_adds"]+=len(result)
                yield result

    def solve(self,records,start,stop,gap,*,floors=None,stats=None,raw=1,per_cut=0):
        terms=self.changes(records,start,stop,gap,floors=floors,stats=stats)
        return solve_changes(terms,stop-start,gap,start=start,per_cut=per_cut,raw=raw,floors=floors)
