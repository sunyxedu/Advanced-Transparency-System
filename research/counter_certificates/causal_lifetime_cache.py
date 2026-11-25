"""Commit an interval cache on genuine retirement events, with no future dates or lifetimes as input."""

from itertools import islice
from math import inf


class _Node:
    __slots__=("value","lazy","left","right")

    def __init__(self):
        self.value=inf
        self.lazy=0
        self.left=self.right=None

    def shift(self,delta):
        self.value+=delta
        self.lazy+=delta

    def push(self):
        if self.lazy:
            for child in (self.left,self.right):
                if child is not None:
                    child.shift(self.lazy)
            self.lazy=0

    def pull(self):
        self.value=min(self.left.value if self.left is not None else inf,
                       self.right.value if self.right is not None else inf)


class _GrowingMinimum:
    def __init__(self):
        self.root=_Node()
        self.width=1
        self.size=0

    def append(self,value):
        if self.size==self.width:
            parent=_Node()
            parent.left=self.root
            parent.pull()
            self.root=parent
            self.width*=2
        node=self.root
        path=[]
        lo,hi=0,self.width
        while hi-lo>1:
            node.push()
            path.append(node)
            mid=(lo+hi)//2
            if self.size<mid:
                if node.left is None:node.left=_Node()
                node,hi=node.left,mid
            else:
                if node.right is None:node.right=_Node()
                node,lo=node.right,mid
        node.value=value
        for ancestor in reversed(path):ancestor.pull()
        self.size+=1

    def add(self,a,b,delta):
        def visit(node,lo,hi):
            if a<=lo and hi<=b:
                node.shift(delta)
                return
            node.push()
            mid=(lo+hi)//2
            if a<mid:visit(node.left,lo,mid)
            if mid<b:visit(node.right,mid,hi)
            node.pull()
        if a<b and delta:visit(self.root,0,self.width)

    def minimum(self,a,b):
        def visit(node,lo,hi):
            if a<=lo and hi<=b:return node.value
            node.push()
            mid=(lo+hi)//2
            if b<=mid:return visit(node.left,lo,mid)
            if a>=mid:return visit(node.right,mid,hi)
            return min(visit(node.left,lo,mid),visit(node.right,mid,hi))
        return visit(self.root,0,self.width)


class CausalCache:
    def __init__(self):
        self.slack=_GrowingMinimum()
        self.scores=_GrowingMinimum()
        self.live={}
        self.retired_retained=set()
        self.seen=set()
        self.live_omissions=0

    def publish(self,budget,born,retired):
        """Retired words were last visible at the preceding cut. New handles can be supplied in any fixed order."""
        if type(budget) is not int or budget<0:
            raise ValueError("invalid original reconstruction budget")
        born=list(born)
        retired=list(retired)
        if len(set(born))!=len(born) or not self.seen.isdisjoint(born):
            raise ValueError("a native word reappeared or was supplied twice")
        if len(set(retired))!=len(retired) or any(v not in self.live for v in retired):
            raise ValueError("retirement of an inactive word")
        t=self.slack.size
        # Identical lifetimes have a common decision capacity; only the chosen identities need differ.
        deaths={}
        for v in retired:
            deaths.setdefault(self.live.pop(v),[]).append(v)
        for a,items in deaths.items():
            self.scores.add(0,a,-len(items))
            omitted=min(len(items),self.slack.minimum(a,t))
            self.slack.add(a,t,-omitted)
            self.scores.add(a,t,-omitted)
            self.retired_retained.update(items[omitted:])
        self.slack.append(budget)
        self.scores.append(budget)
        self.scores.add(0,t,len(born))
        self.seen.update(born)
        self.live.update((v,t) for v in born)
        self.live_omissions=min(len(self.live),self.scores.root.value)
        return self.minimum_words()

    def minimum_words(self):
        return len(self.retired_retained)+len(self.live)-self.live_omissions

    def omitted_live(self):
        return set(islice(reversed(self.live),self.live_omissions))

    def exact_bank(self):
        return self.retired_retained | (self.live.keys()-self.omitted_live())
