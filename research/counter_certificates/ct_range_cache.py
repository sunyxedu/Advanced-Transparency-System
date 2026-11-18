"""Minimum direct subtree cache for bounded recomputation of all contiguous posting openings."""

from dataclasses import dataclass
from functools import lru_cache

from ct_cold_disclosure import TreeHash, visit
from packed_digit_runs import require
from rank_page_cover import split_size


@dataclass(frozen=True,slots=True)
class Plan:
    words: int
    keep: bool
    left: object = None
    right: object = None
    provided: bool = False


def minimum_plan(count, factor, allowance, *, leaf_cost=1, frontier_free=False):
    """Return one minimum-size feasible cache; only cached digests may skip subtree recomputation."""
    require(type(count) is int and count>=1 and type(factor) is int and factor>=0
            and type(allowance) is int and allowance>=0 and leaf_cost in (0,1) and type(frontier_free) is bool,
            'invalid subtree budget')
    budget=factor+allowance

    @lru_cache(maxsize=None)
    def table(size,root=False,fringe=False):
        provided=frontier_free and fringe and size & (size-1)==0 and not root
        profiles={}
        def save(cost,p,s,w,candidate):
            if root:
                cost=0
            if cost>budget or w>allowance:
                return
            summary=cost,p,s,w
            old=profiles.get(summary)
            if old is None or candidate.words<old.words:
                profiles[summary]=candidate
        if size==1:
            save(0 if provided else leaf_cost,-factor,-factor,-factor,Plan(0,False,provided=provided))
            if leaf_cost and not root and not provided:
                save(0,-factor,-factor,-factor,Plan(1,True))
        else:
            width=split_size(size)
            child_fringe=fringe and size & (size-1)!=0
            for (cl,pl,sl,wl),lp in table(width,False,child_fringe).items():
                for (cr,pr,sr,wr),rp in table(size-width,False,child_fringe).items():
                    worst=max(wl+cr,wr+cl,pl+sr)
                    if worst>allowance:
                        continue
                    p=max(pl-factor*(size-width),cl+pr)
                    s=max(sr-factor*width,cr+sl)
                    words=lp.words+rp.words
                    save(0 if provided else 1+cl+cr,p,s,worst,Plan(words,False,lp,rp,provided))
                    if not root and not provided:
                        save(0,p,s,worst,Plan(words+1,True,lp,rp))
        # A replacement that is cheaper in all summaries and storage is
        # valid irrespective of the unknown choices at ancestors.
        survivors={}
        for state,plan in sorted(profiles.items(),key=lambda item:(item[1].words,sum(item[0]),item[0])):
            if any(all(a<=b for a,b in zip(other,state)) for other in survivors):
                continue
            survivors[state]=plan
        return survivors

    return min(table(count,True,frontier_free).values(),key=lambda plan:plan.words)


class StaticPostingCache:
    """The input leaf callback uses the native posting ordinal and original raw leaf digest."""

    def __init__(self, count, plan, leaf, *, leaf_cost=1):
        self.count,self.leaf=count,leaf
        self.nodes={}
        self.frontier={}
        self.leaf_cost=leaf_cost
        def build(start,size,how):
            if size==1:
                value=leaf(start)
            else:
                left=split_size(size)
                value=TreeHash.join(build(start,left,how.left),build(start+left,size-left,how.right))
            if how.keep:
                self.nodes[start,size]=value
            elif how.provided:
                self.frontier[start,size]=value
            return value
        self.root=build(0,count,plan)
        require(len(self.nodes)==plan.words,'wrong placement size')
        self.fresh=0

    def subroot(self,start,size):
        node=self.nodes.get((start,size)) or self.frontier.get((start,size))
        if node is not None:
            return node
        self.fresh+=self.leaf_cost if size==1 else 1
        if size==1:
            return self.leaf(start)
        left=split_size(size)
        return TreeHash.join(self.subroot(start,left),self.subroot(start+left,size-left))

    def hidden(self,left,right):
        require(0<=left<right<=self.count,'empty or out-of-range posting interval')
        self.fresh=0
        siblings=[]
        visit(self.count,[(left,right)],lambda s,w:siblings.append(self.subroot(s,w)),lambda _:None,lambda a,b:None)
        return tuple(siblings)
