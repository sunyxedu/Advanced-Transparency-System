"""Retrospective native range roots with locally balanced sparse prefixes and a sampled history catalog."""

from bisect import insort
from dataclasses import dataclass,field
from itertools import groupby

from ct_cold_disclosure import TreeHash
from local_height_range_tree import available
from packed_digit_runs import require
from pascal_packed_archive import Native,PackedView
from rank_page_cover import split_size
from snapshot_hash_archive import Head,occurrence
from vindex_history import digest,uint
from weighted_group_dictionary import branch


def _join(a,b):
    if a is None or b is None:
        return a or b
    return Native(a.count+b.count,branch(a.count,a.digest,b.count,b.digest),a.first,b.last,a,b)


@dataclass(slots=True,eq=False)
class Region:
    lo:int
    hi:int
    a:int
    b:int
    zero:object=None
    one:object=None
    count:int=0
    bucket:object=field(default_factory=list)
    node:object=None


class Master:
    def __init__(self,ordered,cutoff):
        n=len(ordered)
        self.rank={v.first:i for i,v in enumerate(ordered)}
        h=0
        while available(h//2,h-h//2,cutoff)<n:
            h+=1
        self.height=h
        total=available(h//2,h-h//2,cutoff)
        self.potential=total
        self.cells=0
        def make(start,a,b):
            count=available(a,b,cutoff)
            lo,hi=start*n//total,(start+count)*n//total
            if lo==hi:
                return None
            self.cells+=1
            root=Region(lo,hi,a,b)
            if hi>lo+1:
                left=available(a-1,b,cutoff) if a else 0
                root.zero=make(start,a-1,b) if left else None
                root.one=make(start+left,a,b-1) if count>left else None
            return root
        self.root=make(0,h//2,h-h//2)
        self.dirty=set()

    @staticmethod
    def _child(region,rank):
        left=region.zero
        return left if left is not None and rank<left.hi else region.one

    def insert(self,entry,stat):
        def add(r,rank,v):
            r.count+=1
            self.dirty.add(r)
            if r.bucket is None:
                add(self._child(r,rank),rank,v)
                return
            insort(r.bucket,(rank,v))
            if r.count<=1<<(min(r.a,r.b)//3):
                return
            stat['activations']+=1
            stat['migrated_rows']+=len(r.bucket)
            old,r.bucket=r.bucket,None
            for k,x in old:
                add(self._child(r,k),k,x)
        add(self.root,self.rank[entry.first],entry)

    def publish(self,archive,stat):
        def bucket(items,at,n):
            if n<2:
                return items[at][1] if n else None
            k=split_size(n)
            node=_join(bucket(items,at,k),bucket(items,at+k,n-k))
            stat['fallback_joins']+=1
            if archive.catalog:
                archive.fallback.add(node.digest)
            return node
        def refresh(r):
            if r is None or r not in self.dirty:
                return r.node if r else None
            if r.bucket is None:
                a,b=refresh(r.zero),refresh(r.one)
                r.node=_join(a,b)
                stat['dense_joins']+=int(a is not None and b is not None)
                if archive.catalog and r.node.count>1:
                    # Include the frontier at every physical level even across suppressed unary branches.
                    archive.levels.setdefault(r.a+r.b,set()).add(r.node.digest)
            else:
                r.node=bucket(r.bucket,0,r.count)
            if archive.capture is not None and r.count>1:
                archive.capture(len(self.rank),r)
            return r.node
        root=refresh(self.root)
        self.dirty.clear()
        return root


class Retrospective:
    """The last real cut in each power-of-two posting-count class determines that phase's slot order."""
    def __init__(self,ends,frames,*,cutoff=24,catalog=False,capture=None):
        require(type(cutoff) is int and cutoff>=4,'invalid cone cutoff')
        self.raw_hashes={}
        self.heads=[Head(0,0,TreeHash.empty,None)]
        self.work=[]
        self.catalog=catalog
        self.capture=capture
        self.fallback=set()
        self.levels={}
        rows=[]
        cumulative=[0]
        begin=0
        ends=list(ends)
        for size,batch in zip(ends,frames,strict=True):
            require(uint(size) and size>begin,'non-increasing original release')
            seen=set()
            for k,p,h in batch:
                require(type(k) is int and 0<=k<1<<256 and uint(p) and begin<=p<size and digest(h)
                        and (k,p) not in seen and self.raw_hashes.setdefault(p,h)==h,'invalid original posting')
                key=k,p
                seen.add(key)
                rows.append(Native(1,occurrence(k,p,h),key,key))
            cumulative.append(len(rows))
            begin=size
        for bits,members in groupby(range(1,len(cumulative)),key=lambda i:cumulative[i].bit_length()):
            epochs=list(members)
            final=cumulative[epochs[-1]]
            engine=Master(sorted(rows[:final],key=lambda r:r.first),cutoff) if bits else None
            start=0
            for i in epochs:
                stat=dict(activations=0,migrated_rows=0,fallback_joins=0,dense_joins=0,
                          phase_postings=final,phase_last_epoch=epochs[-1],
                          phase_height=engine.height if engine else 0,phase_cells=engine.cells if engine else 0,
                          seed_rows=cumulative[i-1] if i==epochs[0] else 0)
                head=None
                if engine:
                    for v in rows[start:cumulative[i]]:
                        engine.insert(v,stat)
                    head=engine.publish(self,stat)
                require((head.count if head else 0)==cumulative[i],'wrong retrospective native cardinality')
                self.heads.append(Head(ends[i-1],cumulative[i],head.digest if head else TreeHash.empty,head))
                self.work.append(stat)
                start=cumulative[i]

    def snapshot(self,epoch):
        require(uint(epoch) and epoch<len(self.heads),'unknown retrospective cut')
        return PackedView(self,self.heads[epoch])

    def native_cache(self,stride,barrier,*,save_top):
        require(self.catalog and type(stride) is int and stride>=1 and type(barrier) is int and barrier>=0,
                'invalid or disabled retrospective cache catalog')
        chosen=self.fallback.copy()
        for t,items in self.levels.items():
            if t==barrier or t<barrier and not t%stride or t>barrier and save_top:
                chosen.update(items)
        return chosen
