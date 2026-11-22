"""Intern ordered key-subtree expressions once and expose one root of the certified layout catalogue."""

from collections import Counter
from struct import pack

import compact_layout_menu as pruning
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path, verify_inclusion
import weighted_graft_menu as pricing
import weighted_group_dictionary as keys
import weighted_occurrence_profile as tariff


def item(root):
    return TreeHash.leaf(b"ASlayout"+root)


class Catalogue:
    def __init__(self,leaves,heights,*,base=None,positions=0):
        require(len(leaves)==len(heights),"different key and height counts")
        self.joins=[]
        self.ids=[]
        self.tiers=[]
        self.prices=[]
        interned={}
        ordinal={}
        for tree,price in pricing.thresholds(heights):
            self.prices.append(price)
            stack=[]
            todo=[(tree,False)]
            while todo:
                node,combine=todo.pop()
                if not node.children:
                    stack.append(node.start)
                elif combine:
                    right,left=stack.pop(),stack.pop()
                    pair=left,right
                    if pair not in interned:
                        interned[pair]=len(leaves)+len(self.joins)
                        self.joins.append(pair)
                    stack.append(interned[pair])
                else:
                    a,b=node.children
                    todo.extend(((node,True),(b,False),(a,False)))
            end=stack[0]
            if end not in ordinal:
                ordinal[end]=len(self.ids)
                self.ids.append(end)
            self.tiers.append(ordinal[end])
        if not leaves:
            self.ids=[(1<<32)-1]
        self.choices=None
        self.cover_stats=None
        if leaves and base is not None:
            self._restrict(heights,base,positions)
        self.nodes=[keys.Node(1,h) for h in leaves]
        for a,b in self.joins:
            self.nodes.append(keys.join(self.nodes[a],self.nodes[b]))
        self._catalogue()

    def _catalogue(self):
        self.tree=Directory(TreeHash,True)
        for i in range(len(self.ids)):
            self.tree.append_leaf(item(keys.root(self.at(i))))

    def at(self,i):
        require(type(i) is int and 0<=i<len(self.ids),"unknown source layout")
        return self.nodes[self.ids[i]] if self.nodes else None

    def witness(self):
        return (pack(">I",len(self.joins))+b"".join(pack(">II",a,b) for a,b in self.joins)
                +pack(">I",len(self.ids))+b"".join(pack(">I",i) for i in self.ids))

    def opening(self,i):
        return [i,list(inclusion_path(self.tree.at(len(self.ids)),i))]

    def _restrict(self,heights,base,positions):
        intervals=pruning.active_ranges(base,self.prices,positions)
        leaves=len(heights)
        levels=list(heights)
        for a,b in self.joins:
            levels.append(max(levels[a],levels[b])+2)
        profiles=[]
        for root in self.ids:
            pending=[root]
            terms=Counter()
            while pending:
                i=pending.pop()
                if i>=leaves:
                    terms[levels[i]]+=1
                    terms[levels[i]-1]+=1
                    pending.extend(self.joins[i-leaves])
            x=tariff.positive_parts(terms)
            profiles.append([x[t] if t<len(x) else 0 for t in range(len(self.prices))])
        keep,stats=pruning.smallest(intervals,profiles,self.prices,positions)
        used={self.ids[i] for i in keep}
        for j in reversed(range(len(self.joins))):
            if leaves+j in used:
                used.update(self.joins[j])
        joins=[]
        remap={i:i for i in range(leaves)}
        for j,(a,b) in enumerate(self.joins,leaves):
            if j in used:
                remap[j]=leaves+len(joins)
                joins.append((remap[a],remap[b]))
        self.cover_stats=dict(stats,original_roots=len(self.ids),original_joins=len(self.joins))
        self.ids=[remap[self.ids[i]] for i in keep]
        self.joins=joins
        self.tiers=[next((j for j,i in enumerate(keep) if profiles[i][t]==self.prices[t]),None)
                    for t in range(len(self.prices))]
        self.choices=[(lo,hi,self.tiers[t]) for t,(lo,hi) in enumerate(intervals)
                      if lo<=hi and self.tiers[t] is not None]

    def select(self,k,base):
        if self.choices is not None:
            return next(index for lo,hi,index in self.choices if lo<=k<=hi)
        t=min(range(len(self.prices)),key=lambda j:k*j+self.prices[j]+(base[j] if j<len(base) else 0))
        return self.tiers[t]


def check(root,count,opening,value):
    require(type(opening) is list and len(opening)==2 and type(opening[0]) is int and 0<=opening[0]<count
            and type(opening[1]) is list,"invalid original layout-catalogue opening")
    verify_inclusion(count,opening[0],item(value),root,tuple(opening[1]))
