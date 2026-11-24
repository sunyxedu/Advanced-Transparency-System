"""Append original records once and price sparse acquisitions under any previously issued RFC prefix."""

from bisect import bisect_left
from dataclasses import dataclass

import zstandard

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from reader_raw_cover import Node,RawCover,raw_node_prices
from reader_record_prices import record_options,recreate


@dataclass(slots=True)
class Entry:
    time: int
    credit: int
    left: int
    right: int


class Credits:
    """Append-only fractional cascading for the weighted events at aligned dyadic splits."""
    def __init__(self):
        self.cap=1
        self.lists={}
        self.credit={}
        self.events=0
        self.entries=0

    def grow(self,n):
        while self.cap<n:
            old=self.cap
            self.cap*=2
            child=self.lists.get((0,old),())
            if len(child)>=2:
                parent=[Entry(child[j-1].time,0,j,0) for j in range(2,len(child)+1,2)]
                self.lists[0,self.cap]=parent
                self.entries+=len(parent)

    def add(self,first,i,saving):
        require(0<=first<i<self.cap and saving>0,'invalid cross-record rebate')
        width=1<<(first^i).bit_length()
        a=i//width*width
        node=(a,width)
        self.credit[node]=self.credit.get(node,0)+saving
        self.events+=1
        while True:
            left=len(self.lists.get((a,width//2),()))
            right=len(self.lists.get((a+width//2,width//2),()))
            row=self.lists.setdefault(node,[])
            row.append(Entry(i,self.credit.get(node,0),left,right))
            self.entries+=1
            if len(row)%2 or width==self.cap:
                break
            width*=2
            a=i//width*width
            node=(a,width)

    def start(self,n):
        cap=1<<(n-1).bit_length()
        row=self.lists.get((0,cap),())
        return cap,bisect_left(row,n,key=lambda entry:entry.time)

    def descend(self,a,width,count,right,n):
        row=self.lists.get((a,width),())
        prev=row[count-1] if count else None
        cursor=(prev.right if right else prev.left) if prev else 0
        half=width//2
        child=self.lists.get((a+int(right)*half,half),())
        if cursor<len(child) and child[cursor].time<n:
            cursor+=1
        return cursor,prev.credit if prev else 0


class DirectCredits:
    """Linear-storage control. Binary search only at splits with a later recorded change."""
    def __init__(self):
        self.cap=1
        self.credit={}
        self.lists={}
        self.events=0

    @property
    def entries(self):
        return self.events

    def grow(self,n):
        self.cap=1<<(n-1).bit_length()

    def add(self,first,i,saving):
        width=1<<(first^i).bit_length()
        node=i//width*width,width
        value=self.credit.get(node,0)+saving
        self.credit[node]=value
        self.lists.setdefault(node,[]).append((i,value))
        self.events+=1

    def start(self,n):
        return 1<<(n-1).bit_length(),0

    def descend(self,a,width,count,right,n):
        series=self.lists.get((a,width),())
        if not series or series[0][0]>=n:
            return 0,0
        if series[-1][0]<n:
            return 0,series[-1][1]
        j=bisect_left(series,n,key=lambda entry:entry[0])
        return 0,series[j-1][1]


class Archive:
    def __init__(self,distances=(1,4,16),*,cascade=True,keep_payloads=True):
        distances=tuple(distances)
        require(all(type(d) is int and 0<d<1<<64 for d in distances),'invalid record-dictionary distance')
        self.distances=tuple(distances)
        self.compressor=zstandard.ZstdCompressor(level=5)
        self.rows=[]
        self.options=[]
        self.keep_payloads=keep_payloads
        self.perfect={}
        self.credits=Credits() if cascade else DirectCredits()

    @staticmethod
    def _parent(l,r,rebate):
        # Each full-block price includes one block tag. The parent retains one of the two.
        v=Node(l.start,r.end,TreeHash.join(l.digest,r.digest),l,r,l.full+r.full-1-rebate)
        return raw_node_prices(v)

    def append(self,raw,*,references=()):
        require(type(raw) is bytes,'expected original raw bytes')
        i=len(self.rows)
        references=tuple(references)
        require(all(type(j) is int and 0<=j<i for j in references),'invalid earlier source record')
        distances=dict.fromkeys((*self.distances,*(i-j for j in references)))
        desc=record_options(self.rows,i,self.compressor,distances,raw=raw)
        self.rows.append(raw)
        self.options.append(desc if self.keep_payloads else [(j,len(code),code[:1]) for j,code in desc])
        self.credits.grow(i+1)
        current=len(desc[0][1])
        for first,code in sorted(desc[1:],key=lambda item:-item[0]):
            if len(code)<current:
                self.credits.add(first,i,current-len(code))
                current=len(code)
        v=raw_node_prices(Node(i,i+1,TreeHash.leaf(raw),None,None,1+len(desc[0][1])))
        width=1
        self.perfect[i,width]=v
        while v.start&width:
            left=self.perfect[v.start-width,width]
            width*=2
            v=self._parent(left,v,self.credits.credit.get((left.start,width),0))
            self.perfect[v.start,width]=v

    def root(self,n):
        require(type(n) is int and 0<n<=len(self.rows),'unavailable original prefix')
        return self._root(n)

    def _root(self,n):
        cap,count=self.credits.start(n)
        def part(a,width,rank):
            if n==a+width:
                return self.perfect[a,width]
            half=width//2
            mid=a+half
            right=n>mid
            child,rebate=self.credits.descend(a,width,rank,right,n)
            if right:
                return self._parent(self.perfect[a,half],part(mid,half,child),rebate)
            return part(a,half,child)
        return part(0,cap,count)

    def query(self,n,needed):
        return Query(self,self.root(n),needed)

    def quotes(self,i):
        options=self.options[i]
        if self.keep_payloads:
            return [(j,len(code),code[:1]) for j,code in options]
        return options

    def frame(self,a,b):
        out=bytearray(b'I')
        for i in range(a,b):
            if self.keep_payloads:
                out.extend(min((s for j,s in self.options[i] if j>=a),key=len))
            else:
                j,length,tag=min((x for x in self.quotes(i) if x[0]>=a),key=lambda x:x[1])
                code=recreate(self.rows[i],self.rows[j][-4096:] if j<i else None,i-j,tag,self.compressor)
                require(len(code)==length,'stored quote and installed codec differ')
                out.extend(code)
        return bytes(out)


class Query(RawCover):
    """Copy only required ancestor paths. All other prices and digests belong to the immutable source."""
    def __init__(self,archive,root,needed):
        self.archive=archive
        changed=set()
        extent=root.end
        for pos in needed:
            require(type(pos) is int and 0<=pos<extent,'selected position beyond old source')
            a,b=pos,pos+1
            while (a,b) not in changed:
                changed.add((a,b))
                if a==0 and b==extent:
                    break
                if b==extent:
                    # Skip the suppressed unary levels above the terminal ragged span.
                    a-=a&-a
                else:
                    width=2*(b-a)
                    a=a//width*width
                    b=min(extent,a+width)
        self.copied=0
        def overlay(v):
            if (v.start,v.end) not in changed:
                return v
            self.copied+=1
            left,right=v.left,v.right
            l=overlay(left) if left else None
            r=overlay(right) if right else None
            return raw_node_prices(Node(v.start,v.end,v.digest,l,r,v.full,True))
        self.root=overlay(root)

    def _full(self,a,b):
        return self.archive.frame(a,b)
