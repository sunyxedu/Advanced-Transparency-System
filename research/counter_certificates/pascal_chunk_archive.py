"""Maintain native range roots with chunk pointers in compatible constant-weight prefix slots."""

from dataclasses import dataclass
from bisect import bisect_left
from functools import lru_cache
from math import comb,isqrt

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from pascal_packed_archive import Native,PackedArchive,PackedView,SlotTree,_parent,_range_slots
from snapshot_hash_archive import Head,occurrence
from vindex_history import digest,uint
from weighted_group_dictionary import branch


def power2(n):
    return 1<<(n-1).bit_length()


class Slots:
    """Fixed-capacity ordered storage; all resizes are explicit phase changes or chunk splits."""
    _directory=PackedArchive._directory
    _locate=PackedArchive._locate
    _insert=PackedArchive._insert

    def __init__(self,capacity):
        self.capacity=capacity
        self.width=min(capacity,power2(8*capacity.bit_length()))
        self.blocks=capacity//self.width
        self.cells=[None]*capacity
        self.counts=[0]*(2*self.blocks)
        self.ends=[None]*(2*self.blocks)

    def load(self,ordered):
        n=len(ordered)
        for i,item in enumerate(ordered):
            self.cells[(2*i+1)*self.capacity//(2*n)]=item
        self._directory(0,self.blocks)

    def _shape(self,_):
        raise AssertionError('chunk or phase size bound exceeded')


class Plan:
    """Share the physical shape and sampled-node numbering between all chunks of a phase."""
    def __init__(self,width,t,left,threshold):
        self.root=_range_slots(0,width,left,t-left)
        self.kept={}
        def number(n,parent_large):
            large=n.stop-n.first>=threshold
            if large or parent_large:
                self.kept[n.first,n.stop]=len(self.kept)
            if n.left is not None and large:
                number(n.left,True)
                number(n.right,True)
        number(self.root,True)
        self.threshold=threshold


class Phase:
    def __init__(self,maximum,eager):
        self.maximum=maximum
        self.eager=eager
        self.width=max(8,power2(maximum.bit_length()))
        self.slots=max(16,power2(4*((maximum+self.width-1)//self.width)))
        t=0
        while comb(t,t//2)<2*self.width:
            t+=1
        weights=[a for a in range(t+1) if comb(t,a)>=self.width]
        h=t
        while True:
            g=h-t
            cap=h//2
            outer_lo=max(0,cap-max(weights))
            outer_hi=min(g,cap-min(weights))
            if sum(comb(g,x) for x in range(outer_lo,outer_hi+1))>=self.slots:
                break
            h+=1
        self.height,self.suffix=h,t
        self.weights=[]
        @lru_cache(None)
        def available(left,remaining):
            return sum(comb(remaining,i) for i in range(max(0,outer_lo-left),min(remaining,outer_hi-left)+1))
        def visit(at,n,left,remaining):
            if remaining==0:
                require(n==1,'infeasible outer prefix selection')
                self.weights.append(cap-left)
                return SlotTree(at,at+1)
            m=min(n,available(left+1,remaining-1))
            if m==0:
                return visit(at,n,left,remaining-1)
            a=visit(at,m,left+1,remaining-1)
            if n==m:
                return a
            return _parent(a,visit(at+m,n-m,left,remaining-1))
        self.top=visit(0,self.slots,0,g)
        threshold=max(2,isqrt(t**3))
        self.plans={q:Plan(self.width,t,q,threshold) for q in set(self.weights)}


def _native(left,right):
    if left is None or right is None:
        return left or right
    return Native(left.count+right.count,branch(left.count,left.digest,right.count,right.digest),
                  left.first,right.last,left,right)


def _pair(left,right,stat,op):
    if left is None or right is None:
        return left or right
    stat[op]+=1
    return left[0]+right[0],branch(left[0],left[1],right[0],right[1])


class Chunk:
    def __init__(self,phase,values,stat):
        self.phase=phase
        self.storage=Slots(phase.width)
        self.storage.load(values)
        self.cache={q:[None]*len(p.kept) for q,p in phase.plans.items()}
        self.last_update={q:-1 for q in phase.plans}
        self.stamps=[0]*(2*phase.width)
        self.version=0
        self.freeze=None
        self.views={}
        self.first,self.last=values[0].first,values[-1].last
        self.slot=None
        if phase.eager:
            for q in phase.plans:
                self.ensure(q,stat)

    def _latest(self,start,stop):
        a,b=self.phase.width+start,self.phase.width+stop
        latest=0
        while a<b:
            if a&1:
                latest=max(latest,self.stamps[a])
                a+=1
            if b&1:
                b-=1
                latest=max(latest,self.stamps[b])
            a//=2
            b//=2
        return latest

    def ensure(self,q,stat):
        prev=self.last_update[q]
        if prev==self.version:
            stat['current_flavor_hits']+=1
            return
        op='initial_flavor_joins' if prev<0 else 'local_flavor_joins'
        stat['flavor_installs' if prev<0 else 'flavor_refreshes']+=1
        cells=self.storage.cells
        plan=self.phase.plans[q]
        cache=self.cache[q]
        def raw(n):
            if n.left is None:
                v=cells[n.first]
                return (v.count,v.digest) if v else None
            return _pair(raw(n.left),raw(n.right),stat,op)
        def visit(n):
            i=plan.kept[n.first,n.stop]
            if prev>=0:
                stat['stamp_queries']+=1
                if self._latest(n.first,n.stop)<=prev:
                    return cache[i]
            if n.left is None or n.stop-n.first<plan.threshold:
                new=raw(n)
            else:
                new=_pair(visit(n.left),visit(n.right),stat,op)
            cache[i]=new
            return new
        visit(plan.root)
        self.last_update[q]=self.version

    def insert(self,item,stat):
        dirty=[]
        self.storage._insert(item,dirty,stat)
        self.first=min(self.first,item.first)
        self.last=max(self.last,item.last)
        self.freeze=None
        self.views.clear()
        self.version+=1
        a,b=dirty[0]
        a+=self.phase.width
        b+=self.phase.width
        self.stamps[a:b]=[self.version]*(b-a)
        while a>1:
            a//=2
            b=(b+1)//2
            for i in range(a,b):
                self.stamps[i]=max(self.stamps[2*i],self.stamps[2*i+1])
        if self.phase.eager:
            for q in self.phase.plans:
                self.ensure(q,stat)

    def frozen(self,q,stat):
        if q in self.views:
            stat['current_flavor_hits']+=1
            return self.views[q]
        self.ensure(q,stat)
        if self.freeze is None:
            self.freeze=tuple(self.storage.cells)
        plan=self.phase.plans[q]
        n,h=self.cache[q][plan.kept[0,self.phase.width]]
        out=Frozen(n,h,self.first,self.last,plan,self.freeze)
        self.views[q]=out
        return out


@dataclass(frozen=True,slots=True,eq=False)
class Frozen:
    count:int
    digest:bytes
    first:tuple
    last:tuple
    plan:Plan
    cells:tuple


def stat_row():
    return dict(occurrences=0,raw_leaf_hashes=0,top_joins=0,local_flavor_joins=0,initial_flavor_joins=0,
                scanned_slots=0,placed_rows=0,resizes=0,chunk_splits=0,outer_scanned_slots=0,
                outer_placed_pointers=0,outer_dirty_slots=0,top_cells_refreshed=0,
                stamp_queries=0,flavor_installs=0,flavor_refreshes=0,current_flavor_hits=0,
                pointer_moves=0,pointer_flavor_changes=0,phase_rebuild_rows=0,split_rebuilt_rows=0)


class ChunkArchive:
    mode='chunk-range'
    groups=1

    def __init__(self,*,eager=False):
        self.eager=eager
        self.raw_hashes={}
        self.heads=[Head(0,0,TreeHash.empty,None)]
        self.work=[]
        self.n=0
        self.reset(8,[],stat_row())

    def reset(self,bound,items,stat):
        self.phase=Phase(bound,self.eager)
        self.outer=Slots(self.phase.slots)
        width=self.phase.width
        chunks=max(1,(len(items)+width//2-1)//(width//2))
        live=[Chunk(self.phase,items[i*len(items)//chunks:(i+1)*len(items)//chunks],stat)
              for i in range(chunks)] if items else []
        self.outer.load(live)
        stat['phase_rebuild_rows']+=len(items)
        for i,child in enumerate(self.outer.cells):
            if child is not None:
                child.slot=i
        self.dirty=[(0,self.outer.capacity)]

    def _insert_pointer(self,chunk,stat):
        paid=dict(resizes=0,scanned_slots=0,placed_rows=0)
        window=[]
        self.outer._insert(chunk,window,paid)
        a,b=window[0]
        for i in range(a,b):
            value=self.outer.cells[i]
            if value is not None:
                if value.slot is not None and value.slot!=i:
                    stat['pointer_moves']+=1
                    stat['pointer_flavor_changes']+=int(self.phase.weights[value.slot]!=self.phase.weights[i])
                value.slot=i
        self.dirty.append((a,b))
        stat['outer_scanned_slots']+=paid['scanned_slots']
        stat['outer_placed_pointers']+=paid['placed_rows']

    def insert(self,item,stat):
        key=item.first
        if self.n==self.phase.maximum:
            values=[v for c in self.outer.cells if c is not None for v in c.storage.cells if v is not None]
            self.reset(2*self.phase.maximum,values,stat)
            stat['resizes']+=1
        self.n+=1
        if self.n==1:
            self._insert_pointer(Chunk(self.phase,[item],stat),stat)
            return
        outer=self.outer
        window=outer._locate(key)
        a=window*outer.width
        candidates=[c for c in outer.cells[a:a+outer.width] if c is not None]
        child=next((c for c in candidates if key<=c.last),candidates[-1])
        old_slot=child.slot
        if (child.storage.counts[1]+1)*4<=3*self.phase.width:
            child.insert(item,stat)
        else:
            rows=[v for v in child.storage.cells if v is not None]
            rows.insert(bisect_left(rows,key,key=lambda v:v.first),item)
            mid=len(rows)//2
            first=Chunk(self.phase,rows[:mid],stat)
            second=Chunk(self.phase,rows[mid:],stat)
            first.slot=old_slot
            outer.cells[old_slot]=first
            outer._directory(window,window+1)
            self._insert_pointer(second,stat)
            stat['chunk_splits']+=1
            stat['split_rebuilt_rows']+=len(rows)
        outer._directory(window,window+1)
        self.dirty.append((old_slot,old_slot+1))

    def _refresh(self,stat):
        windows=[]
        for a,b in sorted(self.dirty):
            if windows and a<=windows[-1][1]:
                windows[-1]=(windows[-1][0],max(windows[-1][1],b))
            else:
                windows.append((a,b))
        stat['outer_dirty_slots']=sum(b-a for a,b in windows)
        at=0
        def visit(n):
            nonlocal at
            while at<len(windows) and windows[at][1]<=n.first:
                at+=1
            if at==len(windows) or windows[at][0]>=n.stop:
                return
            if n.left is None:
                chunk=self.outer.cells[n.first]
                n.value=chunk.frozen(self.phase.weights[n.first],stat) if chunk else None
                stat['top_cells_refreshed']+=1
                return
            a,b=n.left.value,n.right.value
            visit(n.left)
            visit(n.right)
            l,r=n.left.value,n.right.value
            if l is not a or r is not b:
                stat['top_joins']+=int(l is not None and r is not None)
                n.value=_native(l,r)
        visit(self.phase.top)
        self.dirty=[]

    def publish(self,size,records):
        prior=self.heads[-1]
        require(uint(size) and prior.size<size,'non-increasing original source size')
        rows=[]
        by_pos={}
        for k,p,h in records:
            require(type(k) is int and 0<=k<1<<256 and uint(p) and prior.size<=p<size and
                    digest(h) and by_pos.setdefault(p,h)==h,'invalid native source occurrence')
            rows.append(((k,p),h))
        rows.sort()
        require(uint(prior.count+len(rows)) and all(a[0]<b[0] for a,b in zip(rows,rows[1:])),
                'duplicate or overflowing native source occurrences')
        self.raw_hashes.update(by_pos)
        stat=stat_row()
        for key,h in rows:
            self.insert(Native(1,occurrence(*key,h),key,key),stat)
        self._refresh(stat)
        node=self.phase.top.value
        head=Head(size,self.n,node.digest if node else TreeHash.empty,node)
        require((node.count if node else 0)==self.n,'inconsistent chunk archive cardinality')
        self.heads.append(head)
        stat.update(occurrences=len(rows),raw_leaf_hashes=len(rows),phase_maximum=self.phase.maximum,
                    height=self.phase.height,chunk_width=self.phase.width,suffix=self.phase.suffix,
                    chunks=self.outer.counts[1],slots=self.phase.slots,flavors=len(self.phase.plans),
                    sampled_words_per_chunk=sum(len(v.kept) for v in self.phase.plans.values()))
        stat['internal_hashes']=sum(stat[x] for x in ('top_joins','local_flavor_joins','initial_flavor_joins'))
        self.work.append(stat)
        return head

    def snapshot(self,epoch):
        require(uint(epoch) and epoch<len(self.heads),'unknown historical chunk head')
        return ChunkView(self,self.heads[epoch])

    def storage(self):
        seen=set()
        snapshots={}
        roots=0
        todo=[h.page for h in self.heads if h.page is not None]
        while todo:
            n=todo.pop()
            if n in seen:
                continue
            seen.add(n)
            if isinstance(n,Frozen):
                snapshots[id(n.cells)]=len(n.cells)
                roots+=1
            else:
                todo.extend((n.left,n.right))
        current=[c for c in self.outer.cells if c]
        return dict(live_chunks=len(current),live_outer_slots=self.phase.slots,
                    live_all_chunk_slots=len(current)*self.phase.width,
                    live_flavor_sample_words=sum(len(values) for c in current for values in c.cache.values()),
                    live_shared_local_geometry_nodes=(2*self.phase.width-1)*len(self.phase.plans),
                    live_per_chunk_stamp_words=2*self.phase.width,
                    retained_top_internal=len(seen)-roots,retained_selected_chunk_roots=roots,
                    retained_different_chunk_arrays=len(snapshots),retained_chunk_array_slots=sum(snapshots.values()))


class ChunkView(PackedView):
    def __init__(self,archive,head):
        super().__init__(archive,head)
        self.decoded={}
        self.reconstruction_joins=0

    def resolve(self,node):
        if not isinstance(node,Frozen):
            return node
        if node not in self.decoded:
            def visit(p):
                if p.left is None:
                    return node.cells[p.first]
                a,b=visit(p.left),visit(p.right)
                self.reconstruction_joins+=int(a is not None and b is not None)
                return _native(a,b)
            root=visit(node.plan.root)
            require(root is not None and (root.count,root.digest)==(node.count,node.digest),
                    'historical chunk disagrees with its committed placement')
            self.decoded[node]=root
        return self.decoded[node]

    def page(self,node):
        return super().page(self.resolve(node))

    def summary(self,node,a=0,n=None):
        if n is None:
            return node.count,node.digest
        return super().summary(self.resolve(node),a,n)
