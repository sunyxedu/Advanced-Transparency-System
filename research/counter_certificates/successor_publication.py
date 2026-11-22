"""Maintain immutable occurrence anchors and licensed key terminals, or sorted global prefixes, over original releases."""

from bisect import bisect_left
from collections import Counter
from heapq import merge

import birth_predecessors as birth
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size
from single_successor_index import G0,K0,global_step,key_step,successor,terminal
from successor_rank_layout import Shape


class Vector:
    """Perfect aligned native cells plus memoized ragged heads, retaining point-root write counts."""
    def __init__(self):
        self.layers=[]
        self.ends={}
        self.n=0
        self.root=TreeHash.empty

    def change(self,total,edits):
        require(self.n<=total and all(i in edits for i in range(self.n,total)),'incomplete array extension')
        if not edits:return Counter()
        changed=sorted(edits)
        stats=Counter()
        for h in range(total.bit_length()):
            if len(self.layers)==h:self.layers.append([])
            current=self.layers[h]
            affected=[]
            for j in changed:
                require(j<(total>>h),'point outside new history')
                if h:
                    below=self.layers[h-1]
                    value=TreeHash.join(below[2*j],below[2*j+1]);stats['perfect_joins']+=1
                else:value=edits[j]
                if j==len(current):current.append(value)
                elif current[j]!=value:current[j]=value
                else:continue
                affected.append(j);stats['hash_versions']+=1
            changed=sorted({j//2 for j in affected if (j//2)*2+1<(total>>h)})
        def at(first,n):
            if n&(n-1)==0:return self.layers[n.bit_length()-1][first//n]
            m=split_size(n);l,r=at(first,m),at(first+m,n-m)
            old=self.ends.get((first,n))
            if old and old[:2]==(l,r):return old[2]
            value=TreeHash.join(l,r)
            self.ends[first,n]=(l,r,value);stats['ragged_joins']+=1;stats['hash_versions']+=1
            return value
        self.n=total
        self.root=at(0,total) if total else TreeHash.empty
        return stats


class Archive:
    def __init__(self,*,track_global=True,measure_optimal=False):
        self.track_global=track_global
        self.measure_optimal=measure_optimal
        self.opt_nodes={}
        self.opt_root=TreeHash.empty
        self.sorted=[]
        self.sorted_coords=[]
        self.global_book=Vector()
        self.occ=Vector()
        self.heads=Vector()
        self.birth={}
        self.sort=None
        self.next={None:None}
        self.state={None:(0,K0)}
        self.heads.change(1,{0:terminal(None,None,0,K0)})
        self.history=[(self.global_book.root,self.occ.root,self.heads.root)]
        self.costs=[]

    def neighbors(self,k):
        a=b=None
        p=self.sort
        while p is not None:
            if p.key<k:a,p=p.key,p.right
            else:b,p=p.key,p.left
        return a,b

    def publish(self,triples):
        events=sorted(triples,key=lambda x:(x[1],x[0]))
        require(len({(k,p) for k,p,_ in events})==len(events),'repeated original occurrence')
        fresh={}
        touched=set()
        old_n=self.occ.n
        for i,(k,p,raw) in enumerate(events):
            if k not in self.birth:
                l,r=self.neighbors(k)
                self.sort=birth.insert(self.sort,k,p)
                self.next[l]=k;self.next[k]=r
                self.birth[k]=len(self.birth)+1
                self.state[k]=(0,K0)
                touched.add(l)
            prev,c=self.state[k]
            require(prev<=p,'reordered original key')
            fresh[old_n+i]=successor(k,p,prev,c)
            self.state[k]=p+1,key_step(prev,c,p,raw)
            touched.add(k)
        added=self.occ.change(old_n+len(events),fresh)
        heads={0 if k is None else self.birth[k]:terminal(k,self.next[k],*self.state[k]) for k in touched}
        updated=self.heads.change(len(self.birth)+1,heads)
        # Global ranks are lexicographic. Keep the old unchanged prefix and recompute the suffix exactly.
        if self.track_global:
            batch=sorted(events)
            first=bisect_left(self.sorted_coords,batch[0][:2]) if batch else len(self.sorted)
            suffix=list(merge(self.sorted[first:],batch))
            self.sorted[first:]=suffix
            self.sorted_coords[first:]=[r[:2] for r in suffix]
            prior=self.global_book.layers[0][first-1] if first else G0
            values={}
            for i,(k,p,raw) in enumerate(suffix,first):
                prior=global_step(prior,k,p,raw);values[i]=prior
            changed=self.global_book.change(len(self.sorted),values)
        else:
            suffix=()
            changed=Counter()
        stats=dict(new_occurrences=len(events),global_prefix_rehash=len(suffix),
                   older_global_prefixes_invalidated=len(suffix)-len(events) if self.track_global else 0,global_points=changed,
                   chronological_points=added,terminal_points=updated,terminal_leaf_edits=len(heads))
        if self.measure_optimal:
            require(self.track_global,'optimal rank shape requires the globally ordered rolling values')
            layout=Shape.make(len(self.sorted),True)
            fresh={};hashed=0;visited=0
            def parts(i,w):
                nonlocal hashed,visited
                if w==1:return self.global_book.layers[0][i]
                visited+=1
                m=layout.cut(i,w);l,r=parts(i,m),parts(i+m,w-m)
                old=self.opt_nodes.get((i,w))
                if old is not None and old[:2]==(l,r):
                    fresh[i,w]=old
                    return old[2]
                h=TreeHash.join(l,r);hashed+=1;fresh[i,w]=(l,r,h)
                return h
            self.opt_root=parts(0,len(self.sorted)) if self.sorted else TreeHash.empty
            self.opt_nodes=fresh
            stats['optimized_internal_joins']=hashed;stats['optimized_nodes_examined']=visited
        self.costs.append(stats)
        result=self.global_book.root,self.occ.root,self.heads.root
        self.history.append(result)
        return result
