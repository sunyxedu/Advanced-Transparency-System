"""Serve all historical windows while retaining only a certified posting suffix's payload nodes."""

from bisect import bisect_left
from dataclasses import dataclass

from ct_cold_disclosure import TreeHash, visit
from ct_posting_gaps import SuffixRule, dyadic_gap, right_siblings
from ct_semantic_epoch import CountedProof, State, read_counted, sealed
from ct_semantic_index import Patricia, PayloadProof, bound_leaf, direct_opening, key_bytes, verify_key
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import verify_consistency
from vindex_history import digest, fold, leaf, uint, verify_positions, verify_raw_records, window


class HeightStore:
    """Removing an obsolete stride level releases only that level's nodes and counters."""
    def __init__(self):
        self.stride=1
        self.nodes={}
        self.gaps={}
        self.dropped_nodes=self.dropped_gaps=0

    def advance(self,source_size):
        height=source_size.bit_length()
        desired=1 << (height.bit_length()-1)
        while self.stride<desired:
            self.dropped_nodes+=len(self.nodes.pop(self.stride,{}))
            self.dropped_gaps+=len(self.gaps.pop(self.stride,{}))
            self.stride*=2


class LateTree:
    def __init__(self, factor, allowance, retain_all=False, stride=1, pool=None, key=None):
        self.rule=SuffixRule(factor,allowance)
        if retain_all:
            self.rule.first_retained=0
        self.peaks=[]
        self.pool,self.key=pool,key
        self.nodes={} if pool is None else None
        self.gaps=[] if pool is None else None
        self.gap_total=0
        self.fixed_stride=stride

    @property
    def stride(self):
        return self.fixed_stride if self.pool is None else self.pool.stride

    def _keep_node(self,first,width,node):
        if self.pool is None:
            self.nodes[first,width]=node
        else:
            self.pool.nodes.setdefault(width,{})[self.key,first]=node

    def append(self, position, node):
        first=self.rule.count
        if self.rule.append(position):
            for a,w,h in self.peaks:
                if w>=self.stride:
                    self._keep_node(a,w,h)
        retain=self.rule.first_retained is not None
        width=1
        if retain:
            self.gap_total+=self.rule.last_gap
            end=first+1
            if end%self.stride==0:
                if self.pool is None:
                    self.gaps.append(self.gap_total)
                else:
                    self.pool.gaps.setdefault(end & -end,{})[self.key,first]=self.gap_total
            if width>=self.stride:
                self._keep_node(first,width,node)
        while self.peaks and self.peaks[-1][1]==width:
            first,_,left=self.peaks.pop()
            width*=2
            node=TreeHash.join(left,node)
            if retain and width>=self.stride:
                self._keep_node(first,width,node)
        self.peaks.append((first,width,node))

    def root(self):
        return fold([h for _,_,h in self.peaks]) if self.peaks else TreeHash.empty

    def gap_at(self,rank,positions):
        first=self.rule.first_retained
        require(first is not None and first<=rank<self.rule.count,'rank outside retained gap summaries')
        if rank==self.rule.count-1:
            return self.gap_total
        first_sample=first | (self.stride-1)
        last_sample=(rank+1)//self.stride*self.stride-1
        if last_sample>=first_sample:
            if self.pool is None:
                total=self.gaps[(last_sample-first_sample)//self.stride]
            else:
                end=last_sample+1
                total=self.pool.gaps[end & -end][self.key,last_sample]
            start=last_sample+1
        else:
            total,start=0,first
        for i in range(max(1,start),rank+1):
            total+=dyadic_gap(positions[i-1]+1,positions[i])
        return total

    def cut(self,positions,raw_leaf,count=None):
        count=self.rule.count if count is None else count
        require(self.rule.first_retained is not None and self.rule.first_retained<=count<=self.rule.count,
                'payload cut outside retained ranks')
        def perfect(start,width):
            if width>=self.stride:
                return (self.nodes[start,width] if self.pool is None else
                        self.pool.nodes[width][self.key,start])
            stack=[]
            for i in range(width):
                p=positions[start+i]
                node=bound_leaf(p,raw_leaf(p))
                carries=i
                while carries&1:
                    node=TreeHash.join(stack.pop(),node)
                    carries>>=1
                stack.append(node)
            return stack[0]
        if count==self.rule.count:
            mountains=self.peaks
        else:
            mountains=[]
            start=0
            for h in reversed(range(count.bit_length())):
                w=1<<h
                if count&w:
                    mountains.append((start,w,perfect(start,w)))
                    start+=w
        suffixes={}
        root=None
        for start,_,h in reversed(mountains):
            root=h if root is None else TreeHash.join(h,root)
            suffixes[start]=root
        def subroot(start,width):
            if width & (width-1)==0:
                return perfect(start,width)
            require(start+width==count,'ragged posting interval')
            return suffixes[start]
        return subroot


class Posting:
    def __init__(self, factor, allowance, retain_all, stride, pool, key):
        self.positions=[]
        self.normal=Directory(TreeHash,True)
        self.bound=LateTree(factor,allowance,retain_all,stride,pool,key)


@dataclass(frozen=True)
class TailBlock:
    key_path: object
    count: int
    posting: bytes
    rank: int
    hidden: tuple


@dataclass(frozen=True)
class NativeWindow:
    key_path: object
    opening: object
    records: tuple
    original_siblings: tuple
    raw_count: int
    tail: TailBlock | None


def path_words(path):
    return 0 if path is None else 1+len(path.steps)


def hidden_range(count, first, length, subroot):
    siblings=[]
    visit(count,[(first,first+length)],lambda s,w:siblings.append(subroot(s,w)), lambda _:None,lambda a,b:None)
    return tuple(siblings)


def verify_tail(state,key,positions,records,tail):
    require(type(tail) is TailBlock and uint(tail.count) and tail.count<=state.size and uint(tail.rank)
            and positions and tail.rank+len(positions)<=tail.count and len(records)==len(positions)
            and digest(tail.posting) and type(tail.hidden) is tuple
            and len(tail.hidden)<=2*tail.count.bit_length(),'invalid bound range')
    require(verify_key(state.counted,key,tail.key_path)==sealed(tail.count,tail.posting),'wrong bound map')
    hidden=iter(tail.hidden)
    end=object()
    def outside(start,width):
        h=next(hidden,end)
        require(digest(h),'missing auxiliary sibling')
        return h
    def inside(rank):
        i=rank-tail.rank
        require(type(records[i]) is bytes,'invalid returned bytes')
        return bound_leaf(positions[i],TreeHash.leaf(records[i]))
    root=visit(tail.count,[(tail.rank,tail.rank+len(positions))],outside,inside,TreeHash.join)
    require(root==tail.posting and next(hidden,end) is end,'bound membership mismatch')


def read_adaptive(state,pin,original,key,low,high,latest,proof,consistency):
    """Use a state authenticated from genesis and a client-authenticated original CT checkpoint."""
    if type(proof) is CountedProof:
        return read_counted(state,pin,original,key,low,high,latest,proof,consistency)
    require(type(state) is State and type(proof) is NativeWindow and uint(pin) and uint(high) and high<=pin,
            'request outside signed CT checkpoint')
    verify_consistency(pin,state.size,original,state.raw,consistency)
    root=verify_key(state.native,key,proof.key_path)
    positions=verify_positions(root,0,state.size,low,high,latest,proof.opening)
    require(type(proof.records) is tuple and len(proof.records)==len(positions)
            and uint(proof.raw_count) and proof.raw_count<=len(positions),'payload partition')
    take=proof.raw_count
    verify_raw_records(pin,original,positions[:take],proof.records[:take],proof.original_siblings)
    if take<len(positions):
        verify_tail(state,key,positions[take:],proof.records[take:],proof.tail)
    else:
        require(proof.tail is None,'unexpected bound range')
    return tuple(zip(positions,proof.records))


class Archive:
    def __init__(self,factor=1,allowance=2,*,retain_all=False,stride=1,auto_stride=False):
        require(uint(factor) and uint(allowance),'invalid gap profile')
        require(type(auto_stride) is bool and (not auto_stride or stride==1) and type(retain_all) is bool and uint(stride) and stride and stride & (stride-1)==0,
                'invalid retention mode or non-dyadic stride')
        self.stride=stride
        self.pool=HeightStore() if auto_stride else None
        self.factor,self.allowance,self.retain_all=factor,allowance,retain_all
        self.records=[]
        self.raw=Directory(TreeHash,True)
        self.by_key={}
        self.state=None

    def align_stride(self,source_size):
        if self.pool is not None and source_size:
            self.pool.advance(source_size)
            self.stride=self.pool.stride

    def ingest_raw(self,start,records):
        """Idempotent append or check of an overlapping original source range."""
        require(uint(start) and start<=len(self.records) and all(type(r) is bytes for r in records),
                'raw source gap or invalid record')
        shared=min(len(records),len(self.records)-start)
        require(all(self.records[start+i]==records[i] for i in range(shared)),'inconsistent original source retry')
        for raw in records[shared:]:
            self.records.append(raw)
            self.raw.append_leaf(TreeHash.leaf(raw))
        return len(self.records)

    def posting(self,key):
        if key not in self.by_key:
            self.by_key[key]=Posting(self.factor,self.allowance,self.retain_all,self.stride,self.pool,key)
        return self.by_key[key]

    def append(self,raw,keys):
        keys=set(keys)
        require(type(raw) is bytes and all(key_bytes(k) for k in keys),'invalid source projection')
        pos=len(self.records)
        h=TreeHash.leaf(raw)
        self.raw.append_leaf(h)
        self.records.append(raw)
        self.align_stride(len(self.records))
        if keys:
            ordinary,augmented=leaf(pos),bound_leaf(pos,h)
        for key in keys:
            posting=self.posting(key)
            posting.positions.append(pos)
            posting.normal.append_leaf(ordinary)
            posting.bound.append(pos,augmented)
        self.state=None

    def auxiliary_words(self):
        if self.pool is None:
            nodes=sum(len(p.bound.nodes) for p in self.by_key.values())
            gaps=sum(len(p.bound.gaps) for p in self.by_key.values())
        else:
            nodes=sum(map(len,self.pool.nodes.values()))
            gaps=sum(map(len,self.pool.gaps.values()))
        return nodes,gaps

    def publish(self):
        self.native=Patricia({k:p.normal.root() for k,p in self.by_key.items()})
        catalog={k:(len(p.positions),p.bound.root()) for k,p in self.by_key.items()}
        self.counted=Patricia({k:sealed(count,root) for k,(count,root) in catalog.items()})
        self.lookup=catalog.get
        self.state=State(len(self.records),self.raw.root(),self.native.root,self.counted.root)
        return self.state

    def query(self,pin,key,low,high,latest=False,*,mode=None):
        require(self.state is not None and uint(pin) and pin<=self.state.size and high<=pin
                and key_bytes(key),'no compatible current index')
        window(0,pin,low,high,latest)
        metadata=self.lookup(key)
        if metadata is None:
            if mode=='bound' and self.retain_all:
                path=self.counted.open(key)
                return CountedProof(PayloadProof(path,None,(),()),0,None),{'bound':path_words(path)}
            require(mode in (None,'native'),'unavailable bound route')
            path=self.native.open(key)
            return NativeWindow(path,None,(),(),0,None),{'native':path_words(path)}
        posting=self.by_key[key]
        positions=posting.positions
        count,bound_root=metadata
        low_rank,stop=bisect_left(positions,low,0,count),bisect_left(positions,high,0,count)
        first=stop if latest else low_rank
        start=max(low_rank,stop-1) if latest else low_rank
        left,right=first-int(first>0),stop+int(stop<count)
        keep=posting.bound.rule.first_retained
        if keep is not None and keep>=count:
            keep=None
        take=stop-start if keep is None else max(0,min(stop-start,keep-start))
        # The two maps have the same authenticated key set and split positions.
        counted_path=None
        native_path=None if mode=='bound' else self.native.open(key)
        key_size=path_words(native_path)
        if mode=='bound':
            require(keep is not None and left>=keep,'unavailable bound range')
            counted_path=self.counted.open(key)
            key_size=path_words(counted_path)
        native_base=key_size+left.bit_count()+right_siblings(right-1,count)
        # relative compares the additional digest fields against an all-native
        # reply. Prefix-gap sums are retained only where payload nodes are kept.
        relative={'native':0}
        gain=None
        tail_rank=start+take
        if mode!='native' and keep is not None:
            if tail_rank<stop:
                last_cost=posting.bound.gap_at(stop-1,positions)
                if take:
                    gain=(last_cost+right_siblings(positions[stop-1],pin)
                          -right_siblings(positions[tail_rank-1],pin))
                else:
                    gain=(positions[start].bit_count()+last_cost-posting.bound.gap_at(start,positions)
                          +right_siblings(positions[stop-1],pin))
                relative['mixed']=key_size+1+tail_rank.bit_count()+right_siblings(stop-1,count)-gain
            if left>=keep:
                # Here the protected old prefix has no returned positions.
                boundaries=right-left-(stop-start)
                relative['bound']=1+boundaries-(gain or 0)
        chosen=min(relative,key=relative.get) if mode is None else mode
        require(chosen in relative,'unavailable retained route')
        records=tuple(self.records[p] for p in positions[start:stop])
        if chosen=='bound':
            path=counted_path if counted_path is not None else self.counted.open(key)
            opening,l,r=direct_opening(positions,posting.bound.cut(positions,self.raw.layers[0].__getitem__,count),low,high,latest,count)
            boundaries=tuple(self.raw.layers[0][p] for p in positions[l:r] if not low<=p<high)
            result=CountedProof(PayloadProof(path,opening,records,boundaries),count,bound_root)
            all_native=native_base+(gain or 0)
        else:
            opening,_,_=direct_opening(positions,posting.normal.at(count).subroot,low,high,latest,count)
            tail=None
            if chosen=='mixed':
                hidden=hidden_range(count,tail_rank,stop-tail_rank,posting.bound.cut(positions,self.raw.layers[0].__getitem__,count))
                tail=TailBlock(self.counted.open(key),count,bound_root,tail_rank,hidden)
            else:
                take=stop-start
            siblings=[]
            if take:
                cut=self.raw.at(pin)
                visit(pin,[(p,p+1) for p in positions[start:start+take]],lambda s,w:siblings.append(cut.subroot(s,w)),
                      lambda _:None,lambda a,b:None)
            result=NativeWindow(native_path,opening,records,tuple(siblings),take,tail)
            all_native=native_base+len(siblings)+(gain if chosen=='mixed' else 0)
        return result,{name:all_native+delta for name,delta in relative.items()}
