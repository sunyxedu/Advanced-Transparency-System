"""Version sorted pages separately from their sampled historical Merkle digests."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from struct import pack

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size
from vindex_history import digest,uint
from weighted_group_dictionary import branch


def occurrence(k,p,h):
    return TreeHash.leaf(b"BHentry1"+k.to_bytes(32,"big")+pack(">Q",p)+h)


EMPTY=(0,TreeHash.empty)


def sampling(epoch,stride,top_level,budget):
    if budget is None:
        return stride,top_level
    # A cold original point proof and its boundary lookups use only a constant
    # number of paths per band. Round the gap down to keep successive grids nested.
    levels=(epoch+1).bit_length()
    wanted=max(1,((1+budget//(512*levels)).bit_length()-1)//2)
    return 1<<(wanted.bit_length()-1),2*levels


def sampled(level,stride,top,selected):
    if selected is not None:
        return level in selected
    return level%stride==0 or level>=top


class Versions:
    def __init__(self):
        self.dates=[]
        self.values=[]

    def save(self,epoch,value):
        if not self.values or self.values[-1]!=value:
            self.dates.append(epoch)
            self.values.append(value)

    def at(self,epoch):
        i=bisect_right(self.dates,epoch)-1
        require(i>=0,"page did not exist at this source release")
        return self.values[i]


@dataclass(frozen=True,slots=True)
class Page:
    level:int
    slots:tuple
    separators:tuple=()


@dataclass(frozen=True,slots=True)
class Head:
    size:int
    count:int
    digest:bytes
    page:int


class Archive:
    """A four-way insert-only B+ tree with a persistent topology and delayed batch hashing."""
    def __init__(self,stride=1,top_level=1<<30,*,budget=None,levels=None,bulk=True):
        require(type(stride) is int and stride>0 and type(top_level) is int and top_level>=0,"invalid sampling levels")
        require(budget is None or uint(budget),"invalid historical proof budget")
        self.levels=None if levels is None else frozenset(levels)
        require(self.levels is None or budget is None and all(uint(h) for h in self.levels),
                "incompatible historical level selectors")
        self.stride,self.top_level,self.budget=stride,top_level,budget
        self.pages=[Page(0,())]
        self.level_pages={0:[0]}
        self.parents=[None]
        self.history=[Versions()]
        self.history[0].save(0,self.pages[0])
        self.samples=[Versions()]
        if self.levels is None or 0 in self.levels:
            self.samples[0].save(0,{(0,0):EMPTY})
        self.live=[EMPTY]
        self.raw_hashes={}
        self.bulk=bulk
        self.locations={}
        self.terms={}
        self.root=0
        self.heads=[Head(0,0,TreeHash.empty,0)]
        self.work=[]

    def _new(self,page,parent,dirty):
        i=len(self.pages)
        self.pages.append(page)
        self.level_pages.setdefault(page.level,[]).append(i)
        self.history.append(Versions())
        self.samples.append(Versions())
        self.live.append(EMPTY)
        self.parents.append(parent)
        dirty.add(i)
        return i

    def _guides(self,keys):
        """Locate every old predecessor in one multisearch before the original batch changes any pages."""
        guides=[None]*len(keys)
        visits=0
        todo=[(self.root,0,len(keys))] if keys else []
        while todo:
            pid,lo,hi=todo.pop()
            page=self.pages[pid]
            visits+=1
            if page.level==0:
                for i in range(lo,hi):
                    j=bisect_left(page.slots,keys[i])
                    if j:
                        guides[i]=page.slots[j-1]
                    else:
                        # Every other leaf begins with the fence of a non-first child above it.
                        require(pid==0,"incorrect old B+ separator")
            else:
                begin=lo
                for sep,child in zip(page.separators,page.slots):
                    end=bisect_left(keys,sep,begin,hi)
                    if begin<end:
                        todo.append((child,begin,end))
                    begin=end
                if begin<hi:
                    todo.append((page.slots[-1],begin,hi))
        return guides,visits

    def _leaf_for(self,key):
        pid=self.root
        walked=1
        while self.pages[pid].level:
            page=self.pages[pid]
            pid=page.slots[bisect_right(page.separators,key)]
            walked+=1
        return pid,walked

    def _insert_at(self,pid,key,dirty):
        page=self.pages[pid]
        slots=list(page.slots)
        slots.insert(bisect_left(slots,key),key)
        separators=[]
        self.locations[key]=pid
        while True:
            dirty.add(pid)
            if len(slots)<=4:
                self.pages[pid]=Page(page.level,tuple(slots),tuple(separators))
                return
            fence=separators[1] if page.level else slots[2]
            self.pages[pid]=Page(page.level,tuple(slots[:2]),tuple(separators[:1]))
            parent=self.parents[pid]
            right=self._new(Page(page.level,tuple(slots[2:]),tuple(separators[2:])),parent,dirty)
            for item in slots[2:]:
                if page.level:
                    self.parents[item]=right
                else:
                    self.locations[item]=right
            if parent is None:
                self.root=self._new(Page(page.level+1,(pid,right),(fence,)),None,dirty)
                self.parents[pid]=self.parents[right]=self.root
                return
            page=self.pages[parent]
            slots=list(page.slots)
            separators=list(page.separators)
            at=slots.index(pid)
            slots.insert(at+1,right)
            separators.insert(at,fence)
            pid=parent

    def publish(self,size,records):
        require(uint(size) and size>self.heads[-1].size,"non-increasing original source size")
        seen={}
        values={}
        for k,p,raw in records:
            key=k,p
            require(type(k) is int and 0<=k<1<<256 and uint(p) and self.heads[-1].size<=p<size
                    and digest(raw) and key not in seen and values.setdefault(p,raw)==raw,"invalid source occurrence")
            seen[key]=raw
        epoch=len(self.heads)
        dirty=set()
        self.raw_hashes.update(values)
        keys=sorted(seen)
        guides,searches=self._guides(keys) if self.bulk else (None,0)
        previous=None
        for i,key in enumerate(keys):
            self.terms[key]=occurrence(*key,seen[key])
            if guides is not None:
                old=guides[i]
                pred=previous if previous is not None and (old is None or previous>old) else old
                pid=self.locations[pred] if pred is not None else 0
            else:
                pid,work=self._leaf_for(key)
                searches+=work
            self._insert_at(pid,key,dirty)
            previous=key
        changed=set()
        for pid in dirty:
            self.history[pid].save(epoch,self.pages[pid])
            while pid is not None and pid not in changed:
                changed.add(pid)
                pid=self.parents[pid]
        hashes=0
        stride,top=sampling(epoch,self.stride,self.top_level,self.budget)
        def refresh(pid,stable_children=False):
            nonlocal hashes
            page=self.pages[pid]
            micro={}
            def visit(a,n):
                nonlocal hashes
                if n==0:
                    value=EMPTY
                elif n==1:
                    s=page.slots[a]
                    if page.level and not stable_children and s in changed:
                        refresh(s)
                    value=self.live[s] if page.level else (1,self.terms[s])
                else:
                    m=split_size(n)
                    x,l=visit(a,m)
                    y,r=visit(a+m,n-m)
                    value=x+y,branch(x,l,y,r)
                    hashes+=1
                # A single child is recoverable directly in its page or from one source leaf.
                if n!=1 or len(page.slots)==1:
                    micro[a,n]=value
                return value
            self.live[pid]=visit(0,len(page.slots))
            if sampled(page.level,stride,top,self.levels):
                self.samples[pid].save(epoch,micro)
        if changed:
            refresh(self.root)
        writes=hashes
        if self.budget is not None:
            old_stride,old_top=sampling(epoch-1,self.stride,self.top_level,self.budget)
            if old_stride!=stride:
                for level,ids in self.level_pages.items():
                    if level%stride==0 and level%old_stride and level<old_top:
                        for pid in ids:
                            if pid not in changed:
                                refresh(pid,True)
        n,value=self.live[self.root]
        head=Head(size,n,value,self.root)
        self.heads.append(head)
        self.work.append(dict(occurrences=len(seen),edited_pages=len(dirty),hashed_pages=len(changed),
                              internal_hashes=writes,resampling_hashes=hashes-writes,routing_pages=searches))
        return head

    def snapshot(self,epoch,*,levels=None):
        require(uint(epoch) and epoch<len(self.heads),"unknown source release")
        require(levels is None or self.levels is None and self.budget is None and self.stride==1,
                "an arbitrary sampling simulation requires the complete native archive")
        return Snapshot(self,epoch,levels=levels)

    def storage(self):
        sample_maps=[v for log in self.samples for v in log.values]
        return dict(live_pages=len(self.live),source_rows=len(self.terms),raw_values=len(self.raw_hashes),
                    heads=len(self.heads),topology_versions=sum(len(h.values) for h in self.history),
                    sampled_versions=len(sample_maps),sampled_words=sum(len(s) for s in sample_maps),
                    distinct_sampled_hashes=len({h for v in sample_maps for _,h in v.values()}))


class Snapshot:
    def __init__(self,archive,epoch,*,levels=None):
        self.archive,self.epoch=archive,epoch
        self.head=archive.heads[epoch]
        self.hashes=0
        self.memo={}
        self.reads={}
        self.stride,self.top_level=sampling(epoch,archive.stride,archive.top_level,archive.budget)
        self.levels=archive.levels if levels is None else levels

    def page(self,pid):
        if pid not in self.reads:
            self.reads[pid]=self.archive.history[pid].at(self.epoch)
        return self.reads[pid]

    def summary(self,pid,a=0,n=None):
        p=self.page(pid)
        if n is None:
            n=len(p.slots)
        if pid==self.head.page and a==0 and n==len(p.slots):
            return self.head.count,self.head.digest
        cell=pid,a,n
        if cell in self.memo:
            return self.memo[cell]
        value=None
        if sampled(p.level,self.stride,self.top_level,self.levels):
            value=self.archive.samples[pid].at(self.epoch).get((a,n))
        if value is None:
            if not n:
                value=EMPTY
            elif n==1:
                x=p.slots[a]
                value=self.summary(x) if p.level else (1,self.archive.terms[x])
            else:
                m=split_size(n)
                x,l=self.summary(pid,a,m)
                y,r=self.summary(pid,a+m,n-m)
                self.hashes+=1
                value=x+y,branch(x,l,y,r)
        self.memo[cell]=value
        return value

    def rank(self,key):
        pid=self.head.page
        rank=0
        while True:
            page=self.page(pid)
            if not page.level:
                return rank+bisect_left(page.slots,key)
            j=bisect_right(page.separators,key)
            for child in page.slots[:j]:
                rank+=self.summary(child)[0]
            pid=page.slots[j]

    def select(self,rank):
        require(uint(rank) and rank<self.head.count,"unavailable historical occurrence rank")
        pid=self.head.page
        while True:
            p=self.page(pid)
            if not p.level:
                return p.slots[rank]
            for child in p.slots:
                size,_=self.summary(child)
                if rank<size:
                    pid=child
                    break
                rank-=size

    def _cut(self,ranks):
        out=[]
        def work(pid,base,a,n,lo,hi):
            p=self.page(pid)
            if lo==hi:
                size,h=self.summary(pid,a,n)
                out.append([0,size,h])
            elif n==1:
                item=p.slots[a]
                if p.level:
                    work(item,base,0,len(self.page(item).slots),lo,hi)
                else:
                    k,pos=item
                    out.append([1,k.to_bytes(32,"big"),pos,self.archive.raw_hashes[pos]])
            else:
                m=split_size(n)
                left,_=self.summary(pid,a,m)
                mid=bisect_left(ranks,base+left,lo,hi)
                out.append(2)
                work(pid,base,a,m,lo,mid)
                work(pid,base+left,a+m,n-m,mid,hi)
        if ranks:
            p=self.head.page
            work(p,0,0,len(self.page(p).slots),0,len(ranks))
        return out

    def prove_by_rank(self,requests,records,*,positive_only=False):
        """Requests are (routed key, lower inclusive raw index, upper exclusive raw index, latest flag)."""
        need=set()
        outputs=set()
        for k,lo,hi,last in requests:
            validate(k,lo,hi,last,self.head.size)
            if lo==hi:
                require(not positive_only,"positive request is empty")
                continue
            a,b=self.rank((k,lo)),self.rank((k,hi))
            if positive_only:
                require(hi==lo+1 and b==a+1,"specified source occurrence is absent")
                selected,guards=range(a,b),()
            elif last:
                selected=range(max(a,b-1),b)
                guards=(b-1,b)
            else:
                selected=range(a,b)
                guards=(a-1,b)
            for rank in selected:
                outputs.add(self.select(rank)[1])
            need.update(selected)
            need.update(x for x in guards if 0<=x<self.head.count)
        return [b"BHposit1" if positive_only else b"BHquery1",self._cut(sorted(need)),[records[p] for p in sorted(outputs)]]

    def neighbors(self,key):
        pid=self.head.page
        path=[]
        while self.page(pid).level:
            page=self.page(pid)
            j=bisect_right(page.separators,key)
            path.append((page,j))
            pid=page.slots[j]
        leaf=self.page(pid)
        j=bisect_left(leaf.slots,key)
        def adjacent(direction):
            for page,child in reversed(path):
                i=child+direction
                if 0<=i<len(page.slots):
                    neighbor=self.page(page.slots[i])
                    edge=-1 if direction<0 else 0
                    while neighbor.level:
                        neighbor=self.page(neighbor.slots[edge])
                    return neighbor.slots[edge]
            return None
        left=leaf.slots[j-1] if j else adjacent(-1)
        right=leaf.slots[j] if j<len(leaf.slots) else adjacent(1)
        return left,right

    def _members(self,lo,hi):
        todo=[self.head.page]
        while todo:
            page=self.page(todo.pop())
            if page.level:
                a=bisect_right(page.separators,lo)
                b=bisect_left(page.separators,hi)
                todo.extend(reversed(page.slots[a:b+1]))
            else:
                yield from page.slots[bisect_left(page.slots,lo):bisect_left(page.slots,hi)]

    def _key_cut(self,keys):
        out=[]
        def visit(pid,a,n,lo,hi):
            p=self.page(pid)
            if lo==hi:
                size,h=self.summary(pid,a,n)
                out.append([0,size,h])
            elif n==1:
                key=p.slots[a]
                if p.level:
                    visit(key,0,len(self.page(key).slots),lo,hi)
                else:
                    require(hi==lo+1 and keys[lo]==key,"unknown original positive occurrence")
                    k,pos=key
                    out.append([1,k.to_bytes(32,"big"),pos,self.archive.raw_hashes[pos]])
            else:
                m=split_size(n)
                split=p.separators[a+m-1] if p.level else p.slots[a+m]
                j=bisect_left(keys,split,lo,hi)
                out.append(2)
                visit(pid,a,m,lo,j)
                visit(pid,a+m,n-m,j,hi)
        if keys:
            require(self.head.count>0,"positive occurrence requested at empty head")
            r=self.head.page
            visit(r,0,len(self.page(r).slots),0,len(keys))
        return out

    def prove(self,requests,records,*,positive_only=False):
        from rank_envelope_batch import Windows
        need=set()
        outputs=set()
        bounds={}
        windows={}
        for k,lo,hi,last in requests:
            validate(k,lo,hi,last,self.head.size)
            if positive_only:
                require(hi==lo+1,"positive proof requires one raw position")
                need.add((k,lo));outputs.add(lo)
                continue
            if lo==hi:
                continue
            for p in ((hi,) if last else (lo,hi)):
                if (k,p) not in bounds:
                    bounds[k,p]=self.neighbors((k,p))
            before,after=bounds[k,hi]
            if after is not None:
                need.add(after)
            if last:
                if before is not None:
                    need.add(before)
                    if before[0]==k and before[1]>=lo:
                        outputs.add(before[1])
            else:
                guard=bounds[k,lo][0]
                if guard is not None:
                    need.add(guard)
                windows.setdefault(k,[]).append((lo,hi))
        for k,ranges in windows.items():
            union=Windows(ranges)
            for lo,hi in zip(union.starts,union.ends):
                for item in self._members((k,lo),(k,hi)):
                    need.add(item);outputs.add(item[1])
        return [b"BHposit1" if positive_only else b"BHquery1",self._key_cut(sorted(need)),
                [records[p] for p in sorted(outputs)]]


def validate(k,lo,hi,last,n):
    require(type(k) is int and 0<=k<1<<256 and uint(lo) and uint(hi) and lo<=hi<=n and type(last) is bool,
            "invalid original query bounds")


def answer_positions(head,requests,positive,keys,ranks):
    positions=[]
    for k,lo,hi,last in requests:
        validate(k,lo,hi,last,head.size)
        if positive:
            a=bisect_left(keys,(k,lo))
            require(hi==lo+1 and a<len(keys) and keys[a]==(k,lo),"missing promised positive window")
            positions.append((lo,))
            continue
        if lo==hi:
            positions.append(())
            continue
        a=bisect_left(keys,(k,lo))
        b=bisect_left(keys,(k,hi))
        before=(b-1 if last else a-1)
        left=ranks[before] if before>=0 else -1
        right=ranks[b] if b<len(keys) else head.count
        require(right-left-1==(0 if last else b-a),"hidden original occurrence could change the answer")
        positions.append(tuple(p for _,p in keys[max(a,b-1) if last else a:b]))
    return positions


def read(head,requests,packet):
    if type(packet) is list and packet and packet[0] in (b"BHpack01",b"BHpack02"):
        from compact_snapshot_hash import read_compact
        return read_compact(head,requests,packet)
    return _read(head,requests,packet)


def _read(head,requests,packet,prehashed=None):
    actual,values=_root_and_answers(head,requests,packet,prehashed)
    if actual is not None:
        require(actual==head.digest,"different original sorted head")
    return values


def _root_and_answers(head,requests,packet,prehashed=None):
    """Reconstruct a candidate native root. A caller must authenticate it before releasing the answers."""
    require(type(packet) is list and len(packet)==3 and packet[0] in (b"BHquery1",b"BHposit1"),"invalid sorted history proof")
    positive=packet[0]==b"BHposit1"
    _,proof,raw=packet
    require(type(proof) is list and type(raw) is list,"invalid sorted history tables")
    # A completion marker is processed as soon as both children have been read.
    stack=[]
    pending=[]
    offset=0
    ranks,keys,leaves=[],[],{}
    for token in proof:
        require(not stack,"trailing sorted proof term")
        if type(token) is int:
            require(token==2,"unknown sorted branch")
            pending.append(None)
            continue
        require(type(token) is list and token,"invalid sorted proof cell")
        if token[0]==0:
            require(len(token)==3 and uint(token[1]) and token[1]>0 and digest(token[2]),"invalid opaque sorted cell")
            val=token[1],token[2]
        else:
            require(token[0]==1 and len(token)==4 and digest(token[1]) and uint(token[2]) and token[2]<head.size
                    and digest(token[3]),"invalid sorted source leaf")
            k,p=int.from_bytes(token[1],"big"),token[2]
            require((not keys or keys[-1]<(k,p)) and leaves.setdefault(p,token[3])==token[3],"unordered original openings")
            keys.append((k,p))
            ranks.append(offset)
            val=1,occurrence(k,p,token[3])
        offset+=val[0]
        require(offset<=head.count,"sorted proof exceeds authenticated size")
        while pending and pending[-1] is not None:
            n,a=pending.pop()
            m,b=val
            val=n+m,branch(n,a,m,b)
        if pending:
            pending[-1]=val
        else:
            stack.append(val)
    candidate=TreeHash.empty if head.count==0 else None
    if proof:
        require(not pending and len(stack)==1 and stack[0][0]==head.count,"different original sorted cardinality")
        candidate=stack[0][1]
    positions=answer_positions(head,requests,positive,keys,ranks)
    wanted=sorted({p for answer in positions for p in answer})
    require(len(raw)==len(wanted) and all(type(v) is bytes and (TreeHash.leaf(v) if prehashed is None else prehashed[p])==leaves[p] for p,v in zip(wanted,raw)),
            "unbound original output bytes")
    result=dict(zip(wanted,raw))
    return candidate,tuple(tuple((p,result[p]) for p in answer) for answer in positions)
