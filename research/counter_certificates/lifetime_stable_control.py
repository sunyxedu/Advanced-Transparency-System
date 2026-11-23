"""A frozen balanced key partition with native copy-on-write joins at the same historical releases."""

from bisect import bisect_right
from collections import defaultdict

from ct_cold_disclosure import TreeHash
from lifetime_transpose import History,Native,birth_leaf,word
from packed_digit_runs import require
from rank_page_cover import Directory


class Stable:
    birth_open=History.birth_open

    def __init__(self,epochs,lifetimes):
        self.epochs=epochs;self.lives=tuple(lifetimes);self.by=defaultdict(list);events=[[] for _ in range(epochs)]
        for i,(a,b,k,h) in enumerate(self.lives):
            require(word(k) and word(h) and type(a)is int and type(b)is int and 0<=a<b<=epochs,'invalid source key version')
            self.by[k].append((a,b,i));events[a].append((k,h))
        self.keys=sorted(self.by);self.births=Directory(TreeHash,True);rank={k:i for i,k in enumerate(self.keys)}
        for k in self.keys:
            row=self.by[k];row.sort()
            require(row[-1][1]==epochs and all(x[1]==y[0] for x,y in zip(row,row[1:])),'incorrect key history')
            self.births.append_leaf(birth_leaf(k,row[0][0]))
        slots=1<<max(0,(len(self.keys)-1).bit_length())
        self.native=Native();cells=[0]*(2*slots);self.current=[]
        for updates in events:
            parents=set()
            for k,h in updates:
                i=slots+rank[k];cells[i]=self.native.leaf(k,h)
                if i>1:parents.add(i//2)
            while parents:
                nxt=set()
                for i in parents:
                    cells[i]=self.native.merge(cells[2*i],cells[2*i+1])
                    if i>1:nxt.add(i//2)
                parents=nxt
            self.current.append(cells[1])
        self.roots=tuple(self.native.refs[r] for r in self.current)
        self.maximum=[None]
        for i,children in enumerate(self.native.children[1:],1):
            self.maximum.append(self.maximum[children[1]] if children else self.native.objects[i][0])

    def open(self,t,k):
        require(type(t)is int and 0<=t<self.epochs and word(k),'invalid stable-key lookup')
        row=self.by.get(k,());j=bisect_right(row,t,key=lambda v:v[0])-1
        if j<0:return None
        node=self.current[t];rank=0
        while self.native.children[node]:
            left,right=self.native.children[node]
            if k<=self.maximum[left]:node=left
            else:rank+=self.native.refs[left].count;node=right
        item=self.native.at(self.current[t],rank)
        require(item[:2]==(k,self.lives[row[j][2]][3]),'wrong original stable key or head')
        return item
