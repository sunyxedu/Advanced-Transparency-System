"""Replay native bijective carries on entire selected-time hash histories at their true formation counts."""

from dataclasses import dataclass
from packed_digit_runs import require
from temporal_native_fold import changes


class SlotRanks:
    def __init__(self,counts):
        self.counts=counts;self.n=counts[-1];self.cursors={}
        self.table=None
        if len(counts)*max(1,self.n.bit_length())>self.n:
            self.table=[];t=0
            for i in range(self.n+1):
                while t<len(counts) and counts[t]<i:t+=1
                self.table.append(t)

    def rank(self,x,h,role):
        if x>self.n:return len(self.counts)
        if self.table is not None:return self.table[x]
        t=self.cursors.get((h,role),0)
        while t<len(self.counts) and self.counts[t]<x:t+=1
        self.cursors[h,role]=t
        return t


@dataclass(slots=True)
class Link:
    start:int
    height:int
    block:list
    header:list
    tail:object
    cursor:int=0
    used:int=0

    def span(self,lo,hi):
        if lo>=hi:return []
        require(self.used<=lo,'overlapping uses of an older peak header')
        t=self.cursor
        while t+1<len(self.header) and self.header[t+1][0]<=lo:t+=1
        require(self.header and self.header[t][0]<=lo,'unavailable original older header')
        v=[(lo,self.header[t][1])]
        while t+1<len(self.header) and self.header[t+1][0]<hi:t+=1;v.append(self.header[t])
        self.cursor=t;self.used=hi
        return v


class ScheduledRows:
    def __init__(self,suite,counts):
        self.suite=suite;self.counts=counts;self.ranks=SlotRanks(counts)
        self.head=None;self.n=0;self.t=0;self.values=[]
        self.forks=self.header_count=self.peak_runs=self.live_runs=0
        self._output(0)

    def _output(self,n):
        lo=self.t
        while self.t<len(self.counts) and self.counts[self.t]==n:self.t+=1
        if lo==self.t:return
        if self.head is None:top=self.suite.empty
        else:
            vals=self.head.span(lo,self.t)
            require(len(vals)==1,'different native states at identical group counts')
            top=vals[0][1]
        root=self.suite.root(n,top);self.values.extend([root]*(self.t-lo))

    def _push(self,start,h,series,head):
        width=1<<h
        when=self.ranks.rank(self.n,h,'birth')
        if head is not None and head.height==h and head.tail is not None and head.tail.height==h:
            right=head;left=head.tail
            self.live_runs-=len(left.block)+len(left.header)+len(right.block)+len(right.header)
            if when<len(self.counts):
                def join(a,b):
                    require(a is not None and b is not None,'missing row state at native carry')
                    self.forks+=1;return self.suite.join(h+1,a,b)
                parent=changes(left.block,right.block,when,join)
            else:parent=[]
            head=self._push(left.start,h+1,parent,left.tail)
        parent_start=start-start%(width*2)
        stop=self.ranks.rank(parent_start+4*width-1,h,'retire')
        header=[]
        if when<stop:
            earlier=head.span(when,stop) if head is not None else [(when,self.suite.empty)]
            require(series and series[0][0]==when,'incorrect start of peak lifetime')
            i=j=0;v=tail=None
            while (i<len(series) and series[i][0]<stop) or j<len(earlier):
                t=min(series[i][0] if i<len(series) else stop,earlier[j][0] if j<len(earlier) else stop)
                if i<len(series) and series[i][0]==t:v=series[i][1];i+=1
                if j<len(earlier) and earlier[j][0]==t:tail=earlier[j][1];j+=1
                header.append((t,self.suite.header(h,v,tail)));self.header_count+=1
        self.live_runs+=len(series)+len(header);self.peak_runs=max(self.peak_runs,self.live_runs)
        return Link(start,h,series,header,head)

    def add(self,entry):
        require(entry.ordinal==self.n and 0<=entry.born<len(self.counts),'invalid original row ordinal')
        series=[]
        if entry.born!=entry.retired:series.append((entry.born,entry.live))
        if entry.retired is not None:
            require(entry.born<=entry.retired<len(self.counts) and entry.dead is not None,'invalid native row retirement')
            series.append((entry.retired,entry.dead))
        self.n+=1
        self.head=self._push(entry.ordinal,0,series,self.head)
        self._output(self.n)

    def finish(self):
        require(self.t==len(self.counts) and self.n==self.counts[-1],'incomplete original frame history')
        return self.values
