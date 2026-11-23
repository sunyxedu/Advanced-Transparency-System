"""Construct the same two-axis cells using orthogonal range extrema or exact restricted-trie melding."""

from array import array
from bisect import bisect_left
from dataclasses import dataclass
from time import process_time

from ct_semantic_index import key_bytes
from two_axis_layout import Cell,Training as ListTraining,depths,field


class _Training(ListTraining):
    def _inputs(self,names,dates,bits,preinstalled):
        if type(bits) is not int or not 0<=bits<=8192 or names.keys()!=dates.keys():
            raise ValueError('invalid literal capacity or source fields')
        self.bits=bits;self.keys=sorted(names);self.root=None;self.cells=[]
        if any(type(k) is not int or not 0<=k<1<<256 or not key_bytes(names[k]) or
               type(dates[k]) is not int or dates[k]<0 or not preinstalled and not dates[k] for k in self.keys):
            raise ValueError('invalid routed name, activity, or first birth')
        n=len(self.keys);literal=[field(names[k],bits) for k in self.keys]
        ordered=sorted(range(n),key=literal.__getitem__)
        dx,dy=depths(literal,range(n)),depths(self.keys,range(n))
        self.hash_height=max(dy,default=0);self.literal_height=max(dx,default=0)
        xnodes=2*len(set(literal))-1 if n else 0;ynodes=2*n-1 if n else 0
        bound=min(2*(n+sum(dx))-xnodes,2*(n+sum(dy))-ynodes)
        self.work=dict(keys=n,states=0,element_visits=0,candidate_memberships=0,
                       pair_bound=sum((a+1)*(b+1) for a,b in zip(dx,dy)),canonical_state_bound=bound,
                       transitions=0,cap_states=0,depth_sum_literal=sum(dx),depth_sum_hash=sum(dy))
        return ordered,[literal[i] for i in ordered]

    def _leaf(self,key,dates,preinstalled):
        index=len(self.cells);mask=dates[key]
        self.cells.append(Cell(1,key,mask,0 if preinstalled else (mask&-mask).bit_length()-1))
        return index

    def _see(self,count,options):
        index=len(self.cells);self.cells.append(Cell(count,options=tuple(options)))
        self.work['transitions']+=len(options)
        return index

    def _finish(self,*,canonical=False):
        # Assign the same public IDs as the list backend, independently of how
        # the cells were built. This also checks that no unnecessary cell exists.
        if not canonical:
            old=self.cells;order=[self.root];renumber=[-1]*len(old);renumber[self.root]=0;pending=[self.root]
            while pending:
                v=pending.pop()
                for _,_,left,right in old[v].options:
                    for cid in (left,right):
                        if renumber[cid]<0:
                            renumber[cid]=len(order);order.append(cid)
                            if old[cid].count>1:pending.append(cid)
            if len(order)!=len(old):raise ArithmeticError('generated unreachable two-axis cells')
            self.root=0;self.cells=[old[i] for i in order]
            del old,order,pending
            for c in self.cells:
                c.options=tuple((axis,bit,renumber[a],renumber[b]) for axis,bit,a,b in c.options)
            del renumber
        layers=[[] for _ in range(len(self.keys)+1)]
        for i,c in enumerate(self.cells):
            layers[c.count].append(i)
        self._price(layers);self.work['states']=len(self.cells)
        if len(self.cells)>self.work['canonical_state_bound']:raise ArithmeticError('too many nonempty restricted trie cells')


@dataclass(slots=True)
class _Node:
    bit:int                 # least-significant-bit numbering within the full hash
    rep:int
    cid:int
    left:object=None
    right:object=None


class MergeTraining(_Training):
    """A nonempty merge creates exactly one canonical cell; old CIDs survive the destructive meld."""
    def __init__(self,names,dates,bits,*,preinstalled=False):
        start=process_time();order,xs=self._inputs(names,dates,bits,preinstalled)
        self.work.update(mixed_melds=0,terminal_nodes=0)
        if not order:return
        ys=[self.keys[i] for i in order]
        self.work['preprocess_cpu']=process_time()-start;start=process_time()
        def hash_base(lo,hi):
            if hi-lo==1:
                y=ys[lo];return _Node(-1,y,self._leaf(y,dates,preinstalled))
            bit=(ys[lo]^ys[hi-1]).bit_length()-1
            middle=bisect_left(ys,((ys[lo]>>bit)|1)<<bit,lo,hi)
            a,b=hash_base(lo,middle),hash_base(middle,hi)
            cid=self._see(hi-lo,[(1,255-bit,a.cid,b.cid)])
            return _Node(bit,a.rep,cid,a,b)

        def meld(a,b,literal_bit):
            x,y=a.cid,b.cid
            j=(a.rep^b.rep).bit_length()-1
            if j>max(a.bit,b.bit):
                left,right=(b,a) if a.rep>>j&1 else (a,b)
                root=_Node(j,left.rep,-1,left,right)
            elif a.bit>b.bit:
                root=a
                if b.rep>>a.bit&1:root.right=meld(a.right,b,literal_bit)
                else:root.left=meld(a.left,b,literal_bit)
            elif b.bit>a.bit:
                root=b
                if a.rep>>b.bit&1:root.right=meld(a,b.right,literal_bit)
                else:root.left=meld(a,b.left,literal_bit)
            else:
                if a.bit<0:raise ArithmeticError('two distinct keys share a full hash')
                root=a;root.left=meld(a.left,b.left,literal_bit);root.right=meld(a.right,b.right,literal_bit)
            root.cid=self._see(self.cells[x].count+self.cells[y].count,
                [(0,literal_bit,x,y),(1,255-root.bit,root.left.cid,root.right.cid)])
            self.work['mixed_melds']+=1
            return root

        # Literal discriminators may be deeper than Python's recursion limit;
        # hash_base and each meld recurse at most 256 times on the independent hash axis.
        parts=[];tasks=[(0,len(order),-1)]
        while tasks:
            lo,hi,split=tasks.pop()
            if split>=0:
                b=parts.pop();a=parts.pop();parts.append(meld(a,b,split));continue
            bit=(xs[lo]^xs[hi-1]).bit_length()-1
            if bit<0:
                parts.append(hash_base(lo,hi));self.work['terminal_nodes']+=2*(hi-lo)-1;continue
            mid=bisect_left(xs,((xs[lo]>>bit)|1)<<bit,lo,hi)
            tasks.extend(((lo,hi,bits-1-bit),(mid,hi,-1),(lo,mid,-1)))
        self.root=parts[0].cid;del parts,order,xs,ys
        self.work['structural_cpu']=process_time()-start;start=process_time()
        self._finish();self.work['pricing_cpu']=process_time()-start
        if self.work['states']!=self.work['terminal_nodes']+self.work['mixed_melds']:
            raise ArithmeticError('a restricted meld failed to create a unique cell')


class _Ranked:
    """Wavelet matrix rank and range quantile on a permutation, with dense constant-time rank directories."""
    def __init__(self,values):
        self.n=n=len(values);self.levels=[];self.steps=0
        kind='I' if n<1<<32 else 'Q';order=values
        for bit in reversed(range((n-1).bit_length())):
            ranks=array(kind,[0]);small=[];large=[]
            for v in order:
                if v>>bit&1:large.append(v)
                else:small.append(v)
                ranks.append(len(large))
            self.levels.append((bit,len(small),ranks));order=small+large
        # Whole-coordinate ranges result at every level of an opposing comb.
        # Static min/max answers saturated rectangles without scanning their contents.
        self.small=[array(kind,values)];self.large=[array(kind,values)]
        jump=1
        while 2*jump<=n:
            low=self.small[-1];high=self.large[-1]
            self.small.append(array(kind,(min(x,y) for x,y in zip(low,low[jump:]))))
            self.large.append(array(kind,(max(x,y) for x,y in zip(high,high[jump:]))))
            jump*=2

    def extremes(self,l,r):
        j=(r-l+1).bit_length()-1;other=r+1-(1<<j);a,b=self.small[j],self.large[j]
        return min(a[l],a[other]),max(b[l],b[other])

    def less(self,l,r,x):
        if x<=0:return 0
        if x>=self.n:return r-l
        result=0;self.steps+=len(self.levels)
        for bit,z,prefix in self.levels:
            a,b=prefix[l],prefix[r]
            if x>>bit&1:
                result+=r-l-b+a;l,r=z+a,z+b
            else:l,r=l-a,r-b
        return result

    def kth(self,l,r,k):
        answer=0;self.steps+=len(self.levels)
        for bit,z,prefix in self.levels:
            a,b=prefix[l],prefix[r];zeros=r-l-b+a
            if k<zeros:l,r=l-a,r-b
            else:k-=zeros;answer|=1<<bit;l,r=z+a,z+b
        return answer


class _Rectangles:
    def __init__(self,y_of_x):
        self.y_of_x=y_of_x;self.x_of_y=[0]*len(y_of_x)
        for x,y in enumerate(y_of_x):self.x_of_y[y]=x
        self.xy=_Ranked(y_of_x);self.yx=_Ranked(self.x_of_y)
        self.calls=self.one_dimensional=0

    def clip(self,l,r,a,b):
        """Tighten an inclusive Cartesian query to its four attained extrema and return its population."""
        self.calls+=1
        low,high=self.xy.extremes(l,r)
        if a<=low and high<=b:
            self.one_dimensional+=1;return (l,r,low,high),r-l+1
        low,high=self.yx.extremes(a,b)
        if l<=low and high<=r:
            self.one_dimensional+=1;return (low,high,a,b),b-a+1
        i=self.xy.less(l,r+1,a);j=self.xy.less(l,r+1,b+1)
        if i>=j:return None,0
        first=a if l<=self.x_of_y[a]<=r else self.xy.kth(l,r+1,i)
        if j==i+1:
            x=self.x_of_y[first];return (x,x,first,first),1
        last=b if l<=self.x_of_y[b]<=r else self.xy.kth(l,r+1,j-1)
        xl=l if a<=self.y_of_x[l]<=b else self.yx.kth(a,b+1,self.yx.less(a,b+1,l))
        xr=r if a<=self.y_of_x[r]<=b else self.yx.kth(a,b+1,self.yx.less(a,b+1,r+1)-1)
        return (xl,xr,first,last),j-i


class RangeTraining(_Training):
    """Use two range-next/range-previous oracles; never materialize the members of a DP rectangle."""
    def __init__(self,names,dates,bits,*,preinstalled=False):
        start=process_time();order,xvals=self._inputs(names,dates,bits,preinstalled);n=len(order)
        if not n:return
        oracle=_Rectangles(order);self.work['preprocess_cpu']=process_time()-start;start=process_time()
        boxes={};todo=[]
        def intern(box,count):
            if box in boxes:return boxes[box]
            if not count:raise ArithmeticError('empty discriminating-bit child')
            if count==1:cid=self._leaf(self.keys[box[2]],dates,preinstalled)
            else:
                cid=self._see(count,());todo.append((cid,box))
            boxes[box]=cid;return cid
        self.root=intern((0,n-1,0,n-1),n)
        while todo:
            v,(l,r,a,b)=todo.pop();options=[]
            for axis,low,high,values,width in ((0,l,r,xvals,bits),(1,a,b,self.keys,256)):
                bit=(values[low]^values[high]).bit_length()-1
                if bit<0:continue
                cut=bisect_left(values,((values[low]>>bit)|1)<<bit,low,high+1)
                left,right=((l,cut-1,a,b),(cut,r,a,b)) if axis==0 else ((l,r,a,cut-1),(l,r,cut,b))
                options.append((axis,width-1-bit,intern(*oracle.clip(*left)),intern(*oracle.clip(*right))))
            self.cells[v].options=tuple(options);self.work['transitions']+=len(options)
        self.work.update(range_queries=oracle.calls,saturated_queries=oracle.one_dimensional,rank_levels=oracle.xy.steps+oracle.yx.steps)
        del boxes,oracle,order,xvals
        self.work['structural_cpu']=process_time()-start;start=process_time()
        self._finish(canonical=True);self.work['pricing_cpu']=process_time()-start
