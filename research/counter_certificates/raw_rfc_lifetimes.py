"""Content-lifetimes of the original RFC raw tree; aligned rows and absolute suffix slots have direct addresses."""

from array import array
from collections import defaultdict
from functools import cached_property

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require


def perfect_address(end,height):
    require(type(end)is int and end>=1 and type(height)is int and 0<=height<end.bit_length()
            and end%(1<<height)==0,"not an aligned original RFC term")
    return 2*(end-1)-(end-1).bit_count()+height


def suffix_address(n,start,width):
    require(1<width<=n and start+width==n and width&(width-1),"not a right-boundary nonperfect subtree")
    h=width.bit_length()-1
    require(n% (1<<(h+1))==width,"not a native RFC right-spine suffix")
    rank=(n&((1<<h)-1)).bit_count()-1
    require(rank>=0,"no native right-spine rank")
    return rank


def ranges(bits):
    result=[]
    while bits:
        a=(bits&-bits).bit_length()-1
        tail=bits>>a
        length=(tail^(tail+1)).bit_length()-1
        result.append((a,a+length-1))
        bits^=((1<<length)-1)<<a
    return tuple(result)


class RawPlan:
    """Ordinary IDs enumerate all perfect rows, then actual per-epoch nonperfect suffix rows; aliases retain prior IDs."""
    def __init__(self,records,dates):
        self.dates=tuple(dates);epochs=len(self.dates)
        require(all(type(n)is int and 0<n<1<<63 for n in self.dates)
                and all(a<b for a,b in zip(self.dates,self.dates[1:])),"invalid true raw publication calendar")
        self.n=self.dates[-1] if epochs else 0
        require(len(records)>=self.n,"missing original raw records")
        self.perfect_count=2*self.n-self.n.bit_count()
        self.canon=array("q");self.values=[];self.birth=array("I")
        self._first=array("Q");self._size=array("Q")
        self._left=array("q");self._right=array("q")
        lefts,rights=self._left,self._right
        lookup={}
        def intern(h,start,size,l,r,date):
            idx=len(self.canon)
            old=lookup.get(h)
            if old is None:
                old=idx;lookup[h]=idx
            else:
                require(self._size[old]==size and lefts[old]==l and rights[old]==r and
                        (size!=1 or records[self._first[old]]==records[start]),
                        "equal digests have unequal true native preimages")
                h=self.values[old]
            self.canon.append(old);self.values.append(h);self._first.append(start);self._size.append(size)
            self.birth.append(date);lefts.append(l);rights.append(r)
            return old
        stack=[];forests=[];date=0
        for p in range(self.n):
            node=intern(TreeHash.leaf(records[p]),p,1,-1,-1,date)
            width=1;start=p
            while stack and stack[-1][0]==width:
                _,peer=stack.pop()
                start-=width;width*=2
                node=intern(TreeHash.join(self.values[peer],self.values[node]),start,width,peer,node,date)
            stack.append((width,node))
            require(perfect_address(p+1,width.bit_length()-1)==len(self.canon)-1,"inconsistent arithmetic raw order")
            if p+1==self.dates[date]:
                forests.append(tuple(stack));date+=1
        require(len(self.canon)==self.perfect_count and date==epochs,"incomplete perfect calendar")
        self.spine_starts=[0];self.nonperfect_dates=defaultdict(list);self.root_ids=[];self.roots=[]
        for t,(n,forest) in enumerate(zip(self.dates,forests,strict=True)):
            size,tail=forest[-1]
            for width,left in reversed(forest[:-1]):
                size+=width
                logical=self.perfect_count+self.spine_starts[-1]+suffix_address(n,n-size,size)
                require(logical==len(self.canon),"wrong original nonperfect ordinal")
                tail=intern(TreeHash.join(self.values[left],self.values[tail]),n-size,size,left,tail,t)
                self.nonperfect_dates[tail].append(t)
            self.root_ids.append(tail);self.roots.append(self.values[tail])
            self.spine_starts.append(len(self.canon)-self.perfect_count)
        self.pin_ids=set(self.root_ids)
        self.perfect_groups=defaultdict(list);self.suffix_dates=defaultdict(list)
        for i,canonical in enumerate(self.canon):
            if i!=canonical or i in self.pin_ids:continue
            if i<self.perfect_count:self.perfect_groups[self.birth[i]].append(i)
            else:self.suffix_dates[tuple(self.nonperfect_dates[i])].append(i)

    @cached_property
    def nonperfect_masks(self):
        """Optional dense bit-vector projection for callers requiring it."""
        return {i:sum(1<<t for t in dates) for i,dates in self.nonperfect_dates.items()}

    @cached_property
    def suffix_groups(self):
        """Optional bit-vector support -> member IDs; the normal solver uses sparse actual occurrences."""
        return {sum(1<<t for t in dates):ids for dates,ids in self.suffix_dates.items()}

    def native_terms(self):
        """Every unique raw term including pinned terms. Date runs are zero-based, both endpoints included."""
        last=len(self.dates)-1
        for i,h in enumerate(self.values):
            if i!=self.canon[i]:continue
            if i<self.perfect_count:rs=((self.birth[i],last),)
            else:
                seen=self.nonperfect_dates[i]
                begin=previous=seen[0];segments=[]
                for t in seen[1:]:
                    if t!=previous+1:
                        segments.append((begin,previous));begin=t
                    previous=t
                rs=tuple([*segments,(begin,previous)])
            a,b=rs[0] if len(rs)==1 else (None,None)
            yield i,h,a,b,rs

    def operands(self,i):
        """Canonical native child IDs, or () for a leaf. Only the offline plan retains these arrays."""
        require(type(i)is int and 0<=i<len(self.canon),"unknown original raw term")
        k=self.canon[i]
        return () if self._left[k]<0 else (self._left[k],self._right[k])

    def span_size(self,i):
        require(type(i)is int and 0<=i<len(self.canon),"unknown original raw term")
        return self._size[i]

    def preimage(self,i,records):
        """Exact SHA-256 input at a canonical or alias ID, for cross-domain equality audits."""
        i=self.canon[i];a=self._first[i];w=self._size[i];t=self.birth[i]
        if w==1:return b"\0"+records[a]
        k=1<<((w-1).bit_length()-1)
        def word(s,n):
            idx=(self.perfect_count+self.spine_starts[t]+suffix_address(self.dates[t],s,n)
                 if n&(n-1) else perfect_address(s+n,n.bit_length()-1))
            return self.values[idx]
        return b"\1"+word(a,k)+word(a+k,w-k)

    def active_counts(self,kept=()):
        saved=set(kept);E=len(self.dates)
        totals=[0]*(E+1)
        for first,ids in self.perfect_groups.items():
            totals[first]+=sum(i not in saved for i in ids) if saved else len(ids)
        live=0;per=[]
        for t in range(E):
            live+=totals[t];per.append(live)
        for dates,ids in self.suffix_dates.items():
            count=sum(i not in saved for i in ids) if saved else len(ids)
            if count:
                for date in dates:per[date]+=count
        return per

    def solve(self,budgets,*,method="auto"):
        from raw_rfc_laminar_flow import solve,singleton_suffixes
        require(method in ("auto","flow","sweep","singleton"),"unknown raw optimization method")
        if method=="singleton" or method=="auto" and all(len(d)==1 for d in self.suffix_dates):
            return singleton_suffixes(self,budgets)
        if method=="flow":return solve(self,budgets)
        from raw_rfc_laminar_sweep import solve as sweep
        return sweep(self,budgets)
