"""Verify and query a frame's anonymous row types and fanout runs without expanding a long input or any key names."""

from bisect import bisect_left,bisect_right
from itertools import accumulate
from ferrers_profile import RMQ
from margin_type_graph import type_solution
from packed_digit_runs import require


class Anonymous:
    def __init__(self,n,runs,types):
        self.n=n
        self.rows=[(a,b,q) for a,b,q,h in types];self.mult=[h for a,b,q,h in types]
        require(all(x<y for x,y in zip(self.rows,self.rows[1:])) and
                all(0<=a<b<=n and 0<q<b-a and h>0 for a,b,q,h in types),'wrong anonymous row types')
        self.ids={v:i for i,v in enumerate(self.rows)}
        boundaries=sorted({0,n,*[v for a,b,q in self.rows for v in (a,b)]})
        self.starts=[];self.segment_class=[];self.widths=[];self.values=[];self.represent=[]
        end=0
        for a,b,c in runs:
            require(end<=a<b<=n and c>0,'invalid sparse fanout run');end=b
        j=0
        for band,stop in zip(boundaries,boundaries[1:]):
            local={};p=band
            while p<stop:
                while j<len(runs) and runs[j][1]<=p:j+=1
                if j<len(runs) and runs[j][0]<=p:
                    _,b,c=runs[j];next_pos=min(b,stop)
                else:
                    c=0;next_pos=min(stop,runs[j][0]) if j<len(runs) else stop
                if c not in local:
                    local[c]=len(self.widths);self.widths.append(0);self.values.append(c);self.represent.append(p)
                index=local[c];self.widths[index]+=next_pos-p
                self.starts.append(p);self.segment_class.append(index);p=next_pos
        self.starts.append(n)
        self.sizes=[b-a for a,b in zip(self.starts,self.starts[1:])]
        self.extents=[(bisect_left(self.represent,a),bisect_left(self.represent,b)) for a,b,_ in self.rows]
        require(sum(q*h for (_,_,q),h in zip(self.rows,self.mult,strict=True))==
                sum(w*c for w,c in zip(self.widths,self.values,strict=True)),'residual volume mismatch')

    def solve(self,cap=None):
        if len(self.rows)==1 and self.mult[0]==1:
            a,b,r=self.rows[0]
            require(all(c in (0,1) and (c==0 or a<=p<b) for p,c in zip(self.represent,self.values,strict=True)),
                    'singleton row cannot account for these columns')
            # One unresolved row: subtract all original forced entries and the column margin is its bit.
            raw=[0 if c else 2 for c in self.values]
            remap={v:i+1 for i,v in enumerate(sorted({1,*raw}))}
            return ([remap[1]],[remap[x] for x in raw]),dict(pairs=len(self.values),singleton=True)
        return type_solution(self.rows,self.mult,list(zip(self.widths,self.values,strict=True)),self.extents,max_pairs=cap)

    def install(self,row_labels,column_labels):
        limit=len(self.rows)+len(self.widths)
        require(len(row_labels)==len(self.rows) and len(column_labels)==len(self.widths) and
                all(type(x) is int and 0<=x<=limit for x in (*row_labels,*column_labels)),'incorrect typed ranks')
        lhs=sum(h*w*r for h,w,(_,_,r) in zip(self.mult,row_labels,self.rows,strict=True))
        lhs-=sum(w*c*z for w,c,z in zip(self.widths,self.values,column_labels,strict=True))
        order=sorted(range(len(self.widths)),key=column_labels.__getitem__);j=0
        number=[0]*(len(order)+1);mass=number.copy()
        def sums(i):
            x=y=0
            while i:
                x+=number[i];y+=mass[i];i-=i&-i
            return x,y
        rhs=0;stats=[None]*len(self.rows)
        bins={}
        for p,z in enumerate(column_labels):bins.setdefault(z,[]).append(p)
        widths={z:[0,*accumulate(self.widths[p] for p in which)] for z,which in bins.items()}
        for i in sorted(range(len(self.rows)),key=row_labels.__getitem__):
            a,b,r=self.rows[i];z=row_labels[i]
            while j<len(order) and column_labels[order[j]]<z:
                p=order[j];j+=1;k=p+1
                while k<len(number):
                    number[k]+=self.widths[p];mass[k]+=self.widths[p]*column_labels[p];k+=k&-k
            l,h=self.extents[i];x,y=sums(h);u,v=sums(l)
            rhs+=self.mult[i]*(z*(x-u)-(y-v))
            ps=bins.get(z,())
            ties=widths[z][bisect_left(ps,h)]-widths[z][bisect_left(ps,l)] if ps else 0
            need=r-(x-u);require(0<=need<=ties,'infeasible tied counts')
            stats[i]=ties,need
        require(lhs==rhs,'invalid grouped rank certificate')
        labels=[column_labels[j] for j in self.segment_class]
        rmq=RMQ(labels);tie_blocks={}
        for j,z in enumerate(labels):tie_blocks.setdefault(z,[]).append(j)
        self.alpha=tuple(row_labels);self.beta=tuple(column_labels);self.stats=stats
        self.labels=labels;self.rmq=rmq;self.tie_blocks=tie_blocks

    def answer(self,pattern,lo,hi,*,last=False):
        """None denotes a genuine ambiguity. A tuple is an exact, complete result from the authenticated margins."""
        a,b,_=pattern;i=self.ids[pattern];lo=max(lo,a);hi=min(hi,b)
        if lo>=hi:return ()
        l=bisect_right(self.starts,lo)-1;h=bisect_left(self.starts,hi)
        ties,need=self.stats[i];alpha=self.alpha[i];uncertain=False
        if 0<need<ties:
            equal=self.tie_blocks.get(alpha,());where=bisect_left(equal,h)-1
            if where>=0 and equal[where]>=l:
                if not last:return None
                uncertain=True
                # A strictly positive later segment can certify latest without resolving this tie.
                unknown_end=min(hi,self.starts[equal[where]+1])
                if unknown_end>=hi:return None
                l=equal[where]+1;lo=unknown_end
        threshold=alpha+(ties==need)
        if last:
            j=self.rmq.last(l,h,threshold)
            return (None if uncertain else ()) if j is None else (min(hi,self.starts[j+1])-1,)
        return tuple(p for j in self.rmq.report(l,h,threshold)
                     for p in range(max(lo,self.starts[j]),min(hi,self.starts[j+1])))
