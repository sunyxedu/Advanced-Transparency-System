"""Maintain a uniform-budget optimal archive from real retirements by assigning omission tracks."""

from itertools import islice


class _Tails:
    """A historical end time receives all of its tracks at once and never regains a consumed track."""
    def __init__(self,budget):
        self.count=[]
        self.parent=[]
        self.size=[]
        self.floor=[]
        self.available={}
        self.append(budget)

    def _find(self,a):
        while self.parent[a]!=a:
            self.parent[a]=self.parent[self.parent[a]]
            a=self.parent[a]
        return a

    def _merge(self,a,b):
        a,b=self._find(a),self._find(b)
        if a==b:return
        if self.size[a]<self.size[b]:a,b=b,a
        self.parent[b]=a
        self.size[a]+=self.size[b]
        self.floor[a]=min(self.floor[a],self.floor[b])

    def _empty(self,i):
        if i and not self.count[i-1]:self._merge(i-1,i)
        if i+1<len(self.count) and not self.count[i+1]:self._merge(i,i+1)

    def append(self,n):
        i=len(self.count)
        self.count.append(n)
        self.parent.append(i)
        self.size.append(1)
        self.floor.append(i)
        if n:
            self.available[i]=n
        else:
            self._empty(i)

    def take(self,birth,max_items):
        amount=0
        while amount<max_items:
            i=birth if self.count[birth] else self.floor[self._find(birth)]-1
            if i<0:break
            used=min(self.count[i],max_items-amount)
            self.count[i]-=used
            amount+=used
            if self.count[i]:
                self.available[i]=self.count[i]
            else:
                del self.available[i]
                self._empty(i)
        return amount


class UniformCache:
    def __init__(self,budget):
        if type(budget) is not int or budget<0:
            raise ValueError("invalid uniform native recovery budget")
        self.budget=budget
        self.tails=_Tails(budget)
        self.date=0
        self.live={}
        self.seen=set()
        self.retired_retained=set()

    def publish(self,born,retired):
        born=list(born)
        retired=list(retired)
        if len(set(born))!=len(born) or not self.seen.isdisjoint(born):
            raise ValueError("duplicate or returning native term")
        if len(set(retired))!=len(retired) or any(v not in self.live for v in retired):
            raise ValueError("retirement of an inactive native term")
        closed={}
        for v in retired:
            closed.setdefault(self.live.pop(v),[]).append(v)
        moved=0
        for birth,items in closed.items():
            count=self.tails.take(birth,len(items))
            moved+=count
            self.retired_retained.update(items[count:])
        if self.date:
            self.tails.append(moved)
        self.live.update((v,self.date) for v in born)
        self.seen.update(born)
        self.date+=1

    def live_omissions(self):
        # Only the B latest births can be needed. A compressed tail date i means last end i-1.
        births=[self.live[k] for k in islice(reversed(self.live),self.budget)]
        tails=iter(self.tails.available.items())
        endpoint,count=next(tails,(self.date+1,0))
        matched=0
        for birth in reversed(births):
            if count and endpoint<=birth:
                matched+=1
                count-=1
                if not count:
                    endpoint,count=next(tails,(self.date+1,0))
        return matched

    def minimum_words(self):
        return len(self.retired_retained)+len(self.live)-self.live_omissions()

    def exact_bank(self):
        omit=set(islice(reversed(self.live),self.live_omissions()))
        return self.retired_retained | (self.live.keys()-omit)
