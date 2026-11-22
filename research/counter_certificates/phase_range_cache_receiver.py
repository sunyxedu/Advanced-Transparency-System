"""Reconstruct physical-prefix and canonical-bucket witnesses from an independently serialized selective cache."""

from bisect import bisect_left
from itertools import groupby
from types import SimpleNamespace

import external_prefix_caps as caps
from historical_occurrence_ranks import HistoricalRanks
from packed_digit_runs import require
from phase_range_cache import Master,Retrospective
from rank_page_cover import split_size
from snapshot_hash_archive import Head,occurrence,validate
from weighted_group_dictionary import branch


def index_key(n,r):
    return n,r.lo,r.a,r.b,r.count


def export(ends,frames,stride,barrier,*,save_top=True,cutoff=24):
    require(type(stride) is int and stride>=1 and type(barrier) is int and barrier>=0,'invalid physical sampling')
    ends=list(ends)
    frames=[tuple(batch) for batch in frames]
    store={}
    def capture(n,r):
        t=r.a+r.b
        if r.bucket is None:
            if t==barrier or t<barrier and not t%stride or t>barrier and save_top:
                store[index_key(n,r)]=r.node.digest
            return
        refs=[]
        def visit(node):
            if node.left is not None:
                refs.append(node.digest)
                visit(node.left)
                visit(node.right)
        visit(r.node)
        store[index_key(n,r)]=refs
    archive=Retrospective(ends,frames,cutoff=cutoff,capture=capture)
    rows=[[[k.to_bytes(32,'big'),p,h] for k,p,h in batch] for batch in frames]
    data=[b'PHcache1',cutoff,[[h.size,h.count,h.digest] for h in archive.heads],rows,
          [[*address,value] for address,value in sorted(store.items())]]
    return caps.encode(data),archive


class Cache:
    def __init__(self,wire):
        tag,cutoff,heads,frames,stored=caps.decode(wire)
        require(tag==b'PHcache1','invalid selective native cache')
        self.install(cutoff,heads,frames,stored)

    def install(self,cutoff,heads,frames,stored):
        require(len(heads)==len(frames)+1,'incomplete historical calendar')
        self.heads=[Head(*r,None) for r in heads]
        self.saved={tuple(r[:5]):r[5] for r in stored}
        require(len(stored)==len(self.saved),'repeated cached prefix key')
        self.entries={}
        chronological=[]
        for batch in frames:
            for k,p,h in batch:
                key=int.from_bytes(k,'big'),p
                self.entries[key]=(occurrence(*key,h),h)
                chronological.append(key)
        self.phases={}
        for bits,indices in groupby(range(len(heads)),key=lambda i:heads[i][1].bit_length()):
            dates=list(indices)
            if bits:
                n=self.heads[dates[-1]].count
                ranks=HistoricalRanks(chronological[:n])
                master=Master([SimpleNamespace(first=k) for k in ranks.ordered],cutoff)
                self.phases[bits]=n,ranks,master.root

    def snapshot(self,epoch):
        require(type(epoch) is int and 0<=epoch<len(self.heads),'unknown detached phase')
        return WindowView(self,epoch)

    def opening(self,epoch,selected,bodies):
        keys=sorted(set(selected))
        proof,fresh=self.cut(epoch,keys)
        return [b'BHposit1',proof,[bodies[p] for p in sorted({k[1] for k in keys})]],fresh

    def cut(self,epoch,selected):
        head=self.heads[epoch]
        keys=sorted(set(selected))
        require(bool(keys) and head.count,'a nonempty native positive request is required')
        final,wm,root=self.phases[head.count.bit_length()]
        ix=[bisect_left(wm.ordered,k) for k in keys]
        require(all(i<final and wm.ordered[i]==k and k[1]<head.size for i,k in zip(ix,keys,strict=True)),
                'absent native selection')
        prefix={0:0,final:head.count}
        out=[]
        local={}
        fresh=0
        def rank(i):
            if i not in prefix:
                prefix[i]=wm.rank(head.size,wm.ordered[i])
            return prefix[i]
        def refs(r):
            return rank(r.hi)-rank(r.lo) if r is not None else 0
        def key_at(i):
            if i not in local:
                local[i]=wm.select(head.size,i)
            return local[i]
        def emit_leaf(k):
            out.append([1,k[0].to_bytes(32,'big'),k[1],self.entries[k][1]])
        def saved(r,n):
            return self.saved.get((final,r.lo,r.a,r.b,n))
        def opaque(r,n):
            nonlocal fresh
            if not n:
                return None
            if n==1:
                return self.entries[key_at(rank(r.lo))][0]
            value=saved(r,n)
            if value is not None:
                return value[0] if isinstance(value,list) else value
            require(n>1<<(min(r.a,r.b)//3),'missing historical sparse bucket')
            l=refs(r.zero)
            a,b=opaque(r.zero,l),opaque(r.one,n-l)
            if not l or n==l:
                return a or b
            fresh+=1
            return branch(l,a,n-l,b)
        def sparse(table,offset,start,n,lo,hi):
            if lo==hi:
                h=table[offset] if n>1 else self.entries[key_at(start)][0]
                out.append([0,n,h])
            elif n==1:
                emit_leaf(key_at(start))
            else:
                m=split_size(n)
                j=bisect_left(keys,key_at(start+m),lo,hi)
                out.append(2)
                sparse(table,offset+1,start,m,lo,j)
                sparse(table,offset+m,start+m,n-m,j,hi)
        def visit(r,n,lo,hi):
            if lo==hi:
                out.append([0,n,opaque(r,n)])
            elif n==1:
                emit_leaf(key_at(rank(r.lo)))
            elif n<=1<<(min(r.a,r.b)//3):
                table=saved(r,n)
                require(type(table) is list and len(table)==n-1,'missing saved canonical subtree')
                sparse(table,0,rank(r.lo),n,lo,hi)
            else:
                l=refs(r.zero)
                if l and l<n:
                    j=bisect_left(ix,r.zero.hi,lo,hi)
                    out.append(2)
                    visit(r.zero,l,lo,j)
                    visit(r.one,n-l,j,hi)
                elif l:
                    visit(r.zero,l,lo,hi)
                else:
                    visit(r.one,n,lo,hi)
        visit(root,head.count,0,len(keys))
        return out,fresh

class WindowView:
    def __init__(self,archive,epoch):
        self.archive,self.epoch=archive,epoch
        self.head=archive.heads[epoch]
        self.hashes=0

    def prove(self,requests,records,*,positive_only=False):
        target=set();answers=set()
        for k,l,h,last in requests:
            validate(k,l,h,last,self.head.size)
            if l==h or not self.head.count:
                require(not positive_only,'empty positive selection')
                continue
            _,wm,_=self.archive.phases[self.head.count.bit_length()]
            a=wm.rank(self.head.size,(k,l));b=wm.rank(self.head.size,(k,h))
            if positive_only:
                require(h==l+1 and a+1==b,'missing old positive')
                guards=()
            elif last:
                a=max(a,b-1);guards=(b-1,b)
            else:
                guards=(a-1,b)
            for rank in range(a,b):
                value=wm.select(self.head.size,rank)
                target.add(value);answers.add(value[1])
            target.update(wm.select(self.head.size,g) for g in guards if 0<=g<self.head.count)
        if target:
            proof,self.hashes=self.archive.cut(self.epoch,target)
        else:
            proof,self.hashes=[],0
        return [b'BHposit1' if positive_only else b'BHquery1',proof,[records[p] for p in sorted(answers)]]
