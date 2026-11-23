"""A full, lossless original key × source-position incidence matrix near its fanout-ordered Ferrers diagram."""

from bisect import bisect_left,bisect_right
from heapq import merge
from itertools import groupby
from math import comb

from packed_digit_runs import require


class Bits:
    def __init__(self):self.data=bytearray();self.n=0

    def write(self,v,w):
        require(type(v)is int and type(w)is int and w>=0 and 0<=v<1<<w,'wrong unsigned bit field')
        if w>24:
            extra=(-self.n)%8
            if extra:self.write(v>>(w-extra),extra);w-=extra;v&=(1<<w)-1
            full,tail=divmod(w,8);self.data.extend((v>>tail).to_bytes(full,'big'));self.n+=8*full
            self.write(v&((1<<tail)-1),tail);return
        for j in reversed(range(w)):
            if self.n%8==0:self.data.append(0)
            self.data[-1]|=((v>>j)&1)<<(7-self.n%8);self.n+=1

    def gamma(self,n):
        require(type(n)is int and n>0,'positive gamma field required');w=n.bit_length();self.write(n,2*w-1)


class ParseBits:
    def __init__(self,data):require(type(data)is bytes,'invalid binary tape');self.data=data;self.n=0

    def read(self,width):
        require(type(width)is int and 0<=width<=8*len(self.data)-self.n,'truncated binary tape');x=0
        if width>24:
            a=self.n//8;self.n+=width;end=(self.n+7)//8
            return (int.from_bytes(self.data[a:end],'big')>>((-self.n)%8))&((1<<width)-1)
        for _ in range(width):x=(x<<1)|((self.data[self.n//8]>>(7-self.n%8))&1);self.n+=1
        return x

    def gamma(self):
        k=0
        while not self.read(1):k+=1
        return (1<<k)|self.read(k)

    def finish(self):
        remain=8*len(self.data)-self.n;require(remain<8 and self.read(remain)==0,'extra or nonzero tape padding')


def encode_fanout(values):
    """The stable chronological fanout vector determines both its order statistics and time permutation."""
    direct=Bits();runs=Bits();sparse=Bits();last=-1
    for i,c in enumerate(values):
        require(type(c)is int and c>=0,'invalid original fanout');direct.gamma(c+1)
        if c:sparse.gamma(i-last);sparse.gamma(c);last=i
    nonzero=sum(1 for c in values if c);prefix=Bits();prefix.gamma(nonzero+1)
    for j in range(sparse.n):prefix.write((sparse.data[j//8]>>(7-j%8))&1,1)
    for c,items in groupby(values):runs.gamma(sum(1 for _ in items));runs.gamma(c+1)
    return min((bytes([i])+bytes(v.data) for i,v in enumerate((direct,runs,prefix))),key=len)


def decode_fanout(m,D,data):
    require(data,'missing fanout encoding');mode=data[0];inp=ParseBits(data[1:]);c=[]
    if mode==0:c=[inp.gamma()-1 for _ in range(m)]
    elif mode==1:
        while len(c)<m:
            count=inp.gamma();value=inp.gamma()-1;require(count<=m-len(c),'fanout run past epoch');c.extend([value]*count)
    else:
        require(mode==2,'unknown fanout format');n=inp.gamma()-1;require(n<=m,'too many nonempty original rows');c=[0]*m;at=-1
        for _ in range(n):at+=inp.gamma();require(at<m,'fanout slot out of range');c[at]=inp.gamma()
    inp.finish();require(all(v<=D for v in c),'fanout exceeds number of original rows');return c


def encode_changes(defects):
    bits=Bits();changed=[i for i,(low,high) in enumerate(defects) if low or high];bits.gamma(len(changed)+1);previous=-1
    for i in changed:
        low,high=defects[i];require(len(low)==len(high)>0,'unbalanced Ferrers displacement')
        bits.gamma(i-previous);previous=i;bits.gamma(len(low))
        for side in (low,high):
            last=-1
            for pos in side:bits.gamma(pos-last);last=pos
    return bytes(bits.data)


def decode_changes(m,degrees,data):
    inp=ParseBits(data);q=inp.gamma()-1;require(q<=len(degrees),'too many changed rows')
    out=[((),()) for _ in degrees];r=-1
    for _ in range(q):
        r+=inp.gamma();require(r<len(degrees),'unknown row');b=inp.gamma();d=degrees[r];require(b<=min(d,m-d),'excessive row displacement')
        row=[]
        for width in (d,m-d):
            last=-1;positions=[]
            for _ in range(b):last+=inp.gamma();require(last<width,'displacement outside row');positions.append(last)
            row.append(tuple(positions))
        out[r]=tuple(row)
    inp.finish();return out


class RMQ:
    """O(m) words and O(1) range minimum: Cartesian microblock signatures and sparse macroblock minima."""
    def __init__(self,values):
        self.a=values;n=len(values);self.width=max(1,(max(1,n).bit_length()-1)//4);self.micro=[];types={};mins=[]
        for start in range(0,n,self.width):
            block=values[start:start+self.width];stack=[];sig=0
            for x in block:
                while stack and stack[-1]>x:stack.pop();sig<<=1
                stack.append(x);sig=(sig<<1)|1
            sig<<=len(stack);key=(len(block),sig);t=types.get(key)
            if t is None:
                t=[]
                for i in range(len(block)):
                    row=[];p=i
                    for j in range(i,len(block)):
                        if block[j]<block[p]:p=j
                        row.append(p)
                    t.append(row)
                types[key]=t
            self.micro.append(t);mins.append(start+t[0][-1])
        self.levels=[mins];w=1
        while 2*w<=len(mins):
            table=self.levels[-1];self.levels.append([self.less(a,b) for a,b in zip(table,table[w:])]);w*=2

    def less(self,a,b):return a if self.a[a]<self.a[b] else b

    def at(self,l,r):
        require(0<=l<r<=len(self.a),'invalid RMQ window');b=self.width;i,x=divmod(l,b);j,y=divmod(r-1,b)
        if i==j:return i*b+self.micro[i][x][y-x]
        p=self.less(i*b+self.micro[i][x][-1],j*b+self.micro[j][0][y]);n=j-i-1
        if n:
            k=n.bit_length()-1;t=self.levels[k];p=self.less(p,self.less(t[i+1],t[j-(1<<k)]))
        return p

    def report(self,lo,hi,ceiling):
        stack=[(lo,hi)]
        while stack:
            item=stack.pop()
            if type(item)is int:yield item;continue
            a,b=item
            if a>=b:continue
            p=self.at(a,b)
            if self.a[p]<ceiling:stack.extend(((p+1,b),p,(a,p)))

    def last(self,lo,hi,ceiling):
        if lo>=hi or self.a[self.at(lo,hi)]>=ceiling:return None
        end=hi
        while hi-lo>1:
            mid=(lo+hi)//2
            if self.a[self.at(mid,end)]<ceiling:lo=mid
            else:hi=mid
        return lo


class Matrix:
    """Rows are existing keys; rank p is the actual distinct-key fanout order with source-time tie break."""
    @classmethod
    def from_rows(cls,m,rows):
        counts=list(map(len,rows));c=[0]*m
        for row in rows:
            require(all(type(i)is int and 0<=i<m for i in row) and all(a<b for a,b in zip(row,row[1:])),'nonchronological or duplicate position')
            for i in row:c[i]+=1
        order=sorted(range(m),key=lambda p:(-c[p],p));rank=[0]*m
        for i,p in enumerate(order):rank[p]=i
        corrections=[]
        for row,d in zip(rows,counts,strict=True):
            actual={rank[p] for p in row};holes=tuple(d-1-x for x in reversed(range(d)) if x not in actual)
            added=tuple(sorted(x-d for x in actual if x>=d));corrections.append((holes,added))
        return cls(m,counts,c,corrections)

    def __init__(self,m,degrees,c,corrections):
        require(len(c)==m and len(degrees)==len(corrections) and all(type(x)is int and 0<=x<=m for x in degrees)
                and all(type(x)is int and 0<=x<=len(degrees) for x in c),'invalid Ferrers margins')
        self.m,self.degrees,self.fanout,self.corrections=m,list(degrees),list(c),corrections
        self.order=sorted(range(m),key=lambda p:(-c[p],p));self.rank=[0]*m
        for i,p in enumerate(self.order):self.rank[p]=i
        self.rmq=RMQ(self.rank);self.runs=[];self.additions=[];self.b=self.q=self.energy=0
        expected=[0]*(m+1)
        for d in degrees:expected[0]+=1;expected[d]-=1
        total=0
        for p in range(m):total+=expected[p];expected[p]=total
        for d,(holes,added) in zip(degrees,corrections,strict=True):
            b=len(holes);require(b==len(added) and b<=min(d,m-d),'wrong numbers of added and removed cells')
            self.b+=b;self.q+=int(b>0);self.energy+=b+sum(holes)+sum(added)
            for span,v in ((d,holes),(m-d,added)):
                require(all(type(p)is int and 0<=p<span for p in v) and all(a<b for a,b in zip(v,v[1:])),'invalid cell distances')
            hr=[d-1-v for v in holes];ar=[d+v for v in added]
            for p in hr:expected[p]-=1
            for p in ar:expected[p]+=1
            times=sorted(self.order[p] for p in hr);runs=[]
            for p in times:
                if runs and (runs[-1][1]==p or self.rank[self.rmq.at(runs[-1][1],p)]>=d):runs[-1]=(runs[-1][0],p+1)
                else:runs.append((p,p+1))
            self.runs.append(runs);self.additions.append(sorted(self.order[p] for p in ar))
        require(expected[:m]==[c[p] for p in self.order],'Ferrers decoder changed authenticated column degrees')
        moment=sum(i*c[p] for i,p in enumerate(self.order))-sum(d*(d-1)//2 for d in degrees)
        require(moment==self.energy,'incorrect original rank moment')

    def payload(self):return encode_fanout(self.fanout),encode_changes(self.corrections)

    @classmethod
    def decode(cls,m,degrees,value):
        f,d=value;return cls(m,degrees,decode_fanout(m,len(degrees),f),decode_changes(m,degrees,d))

    def window(self,i,lo,hi,latest=False):
        require(type(i)is int and 0<=i<len(self.degrees) and 0<=lo<=hi<=self.m and type(latest)is bool,'invalid original key or window')
        if lo==hi:return ()
        d=self.degrees[i];holes=self.runs[i];plus=self.additions[i]
        first=0 if lo==0 else bisect_right(holes,lo,key=lambda h:h[1]);stop=len(holes) if hi==self.m else bisect_left(holes,hi,key=lambda h:h[0])
        j=0 if lo==0 else bisect_left(plus,lo);k=len(plus) if hi==self.m else bisect_left(plus,hi)
        if latest:
            p=hi;best=plus[k-1] if k>j else None
            for h in reversed(range(first,stop)):
                l,r=holes[h];hit=self.rmq.last(max(lo,r),p,d)
                if hit is not None:return (hit if best is None else max(hit,best),)
                p=l
            hit=self.rmq.last(lo,p,d)
            if hit is None:return (best,) if best is not None else ()
            return (hit if best is None else max(hit,best),)
        def unchecked_baseline():
            p=lo
            for h in range(first,stop):
                l,r=holes[h];yield from self.rmq.report(p,min(l,hi),d);p=max(p,r)
            yield from self.rmq.report(p,hi,d)
        return tuple(merge(unchecked_baseline(),plus[j:k]))


def audit_edits(m,degrees,c,corrections,cell):
    """The supplied predicate must itself be source-authenticated for BOTH true and false cells."""
    order=sorted(range(m),key=lambda p:(-c[p],p));energy=sum(i*c[p] for i,p in enumerate(order))-sum(d*(d-1)//2 for d in degrees)
    paid=0
    for i,(d,(holes,extras)) in enumerate(zip(degrees,corrections,strict=True)):
        require(len(holes)==len(extras) and len(set(holes))==len(holes) and len(set(extras))==len(extras),'bad claimed discrepancy pairs')
        for v in holes:require(0<=v<d and cell(i,order[d-1-v]) is False,'a claimed original hole is occupied')
        for v in extras:require(0<=v<m-d and cell(i,order[d+v]) is True,'an added original cell is absent')
        paid+=len(holes)+sum(holes)+sum(extras)
    require(paid==energy,'rank moment leaves undisclosed true discrepancies')


def posting(rows,m,*,bounds=False):
    """Universal conventional positional-list controls, with optional independently licensed first/last/count."""
    ranked=Bits();gaps=Bits()
    for row in rows:
        n=len(row);a,b=(row[0]+1,row[-1]) if bounds and n>=2 else (0,m)
        selected=row[1:-1] if bounds else row
        if bounds and n<2:selected=()
        N=max(0,b-a);r=len(selected);limit=comb(N,r);ranked_positions=selected
        if r>N//2:
            contains=set(selected);ranked_positions=(v for v in range(a,b) if v not in contains)
        code=sum(comb(pos-a,j) for j,pos in enumerate(ranked_positions,1))
        ranked.write(code,(limit-1).bit_length());last=a-1
        for pos in selected:gaps.gamma(pos-last);last=pos
    return min((bytes([mode])+bytes(t.data) for mode,t in enumerate((ranked,gaps))),key=len)


def posting_read(m,degrees,extrema,packet):
    mode=packet[0];require(mode in (0,1),'invalid ordinary posting codec');t=ParseBits(packet[1:]);rows=[]
    for i,n in enumerate(degrees):
        if extrema is not None and n<2:rows.append((extrema[i][0],) if n else ()); continue
        a,b=(extrema[i][0]+1,extrema[i][1]) if extrema is not None else (0,m);N=max(0,b-a);r=n-2 if extrema is not None else n
        if mode==0:
            bound=comb(N,r);code=t.read((bound-1).bit_length());require(code<bound,'out-of-range original posted subset')
            upper=N;chosen=[]
            complement=r>N//2
            for j in reversed(range(1,(N-r if complement else r)+1)):
                lo=j-1;hi=upper
                while hi-lo>1:
                    mid=(lo+hi)//2
                    if comb(mid,j)<=code:lo=mid
                    else:hi=mid
                chosen.append(lo+a);code-=comb(lo,j);upper=lo
            require(code==0,'noncanonical ordinal subset');chosen.reverse()
            if complement:
                excluded=set(chosen);chosen=[v for v in range(a,b) if v not in excluded]
        else:
            chosen=[];last=a-1
            for _ in range(r): last+=t.gamma();require(last<b,'posting gap outside original extent');chosen.append(last)
        rows.append(tuple(chosen) if extrema is None else (extrema[i][0],*chosen,extrema[i][1]))
    t.finish();return rows
