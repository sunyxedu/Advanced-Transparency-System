"""Serve all historical windows while retaining only a certified posting suffix's payload nodes."""

from bisect import bisect_left
from dataclasses import dataclass

from ct_cold_disclosure import TreeHash, visit
from ct_posting_gaps import SuffixRule, right_siblings
from ct_semantic_epoch import CountedProof, State, read_counted, sealed
from ct_semantic_index import Patricia, PayloadProof, bound_leaf, direct_opening, key_bytes, verify_key
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import verify_consistency
from vindex_history import digest, fold, leaf, uint, verify_positions, verify_raw_records, window


class LateTree:
    def __init__(self, factor, allowance, retain_all=False):
        self.rule=SuffixRule(factor,allowance)
        if retain_all:
            self.rule.first_retained=0
        self.peaks=[]
        self.nodes={}
        self.gaps=[]

    def append(self, position, node):
        first=self.rule.count
        if self.rule.append(position):
            self.nodes.update({(a,w):h for a,w,h in self.peaks})
        retain=self.rule.first_retained is not None
        width=1
        if retain:
            self.gaps.append((self.gaps[-1] if self.gaps else 0)+self.rule.last_gap)
            self.nodes[first,width]=node
        while self.peaks and self.peaks[-1][1]==width:
            first,_,left=self.peaks.pop()
            width*=2
            node=TreeHash.join(left,node)
            if retain:
                self.nodes[first,width]=node
        self.peaks.append((first,width,node))

    def root(self):
        return fold([h for _,_,h in self.peaks]) if self.peaks else TreeHash.empty

    def cut(self):
        suffixes={}
        root=None
        for start,_,h in reversed(self.peaks):
            root=h if root is None else TreeHash.join(h,root)
            suffixes[start]=root
        def subroot(start,width):
            if width & (width-1)==0:
                return self.nodes[start,width]
            require(start+width==self.rule.count,'ragged posting interval')
            return suffixes[start]
        return subroot


class Posting:
    def __init__(self, factor, allowance, retain_all):
        self.positions=[]
        self.normal=Directory(TreeHash,True)
        self.bound=LateTree(factor,allowance,retain_all)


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
    def __init__(self,factor=1,allowance=2,*,retain_all=False):
        require(uint(factor) and uint(allowance),'invalid gap profile')
        require(type(retain_all) is bool,'invalid retention mode')
        self.factor,self.allowance,self.retain_all=factor,allowance,retain_all
        self.records=[]
        self.raw=Directory(TreeHash,True)
        self.by_key={}
        self.state=None

    def append(self,raw,keys):
        keys=set(keys)
        require(type(raw) is bytes and all(key_bytes(k) for k in keys),'invalid source projection')
        pos=len(self.records)
        h=TreeHash.leaf(raw)
        self.raw.append_leaf(h)
        self.records.append(raw)
        if keys:
            ordinary,augmented=leaf(pos),bound_leaf(pos,h)
        for key in keys:
            if key not in self.by_key:
                self.by_key[key]=Posting(self.factor,self.allowance,self.retain_all)
            posting=self.by_key[key]
            posting.positions.append(pos)
            posting.normal.append_leaf(ordinary)
            posting.bound.append(pos,augmented)
        self.state=None

    def publish(self):
        self.native=Patricia({k:p.normal.root() for k,p in self.by_key.items()})
        self.counted=Patricia({k:sealed(len(p.positions),p.bound.root()) for k,p in self.by_key.items()})
        self.state=State(len(self.records),self.raw.root(),self.native.root,self.counted.root)
        return self.state

    def query(self,pin,key,low,high,latest=False,*,mode=None):
        require(self.state is not None and uint(pin) and pin<=self.state.size and high<=pin
                and key_bytes(key),'no compatible current index')
        window(0,pin,low,high,latest)
        if key not in self.by_key:
            if mode=='bound' and self.retain_all:
                path=self.counted.open(key)
                return CountedProof(PayloadProof(path,None,(),()),0,None),{'bound':path_words(path)}
            require(mode in (None,'native'),'unavailable bound route')
            path=self.native.open(key)
            return NativeWindow(path,None,(),(),0,None),{'native':path_words(path)}
        posting=self.by_key[key]
        positions=posting.positions
        count=len(positions)
        low_rank,stop=bisect_left(positions,low),bisect_left(positions,high)
        first=stop if latest else low_rank
        start=max(low_rank,stop-1) if latest else low_rank
        left,right=first-int(first>0),stop+int(stop<count)
        keep=posting.bound.rule.first_retained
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
                cumulative=posting.bound.gaps
                if take:
                    gain=(cumulative[stop-1-keep]+right_siblings(positions[stop-1],pin)
                          -right_siblings(positions[tail_rank-1],pin))
                else:
                    gain=(positions[start].bit_count()+cumulative[stop-1-keep]-cumulative[start-keep]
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
            opening,l,r=direct_opening(positions,posting.bound.cut(),low,high,latest)
            boundaries=tuple(self.raw.layers[0][p] for p in positions[l:r] if not low<=p<high)
            result=CountedProof(PayloadProof(path,opening,records,boundaries),count,posting.bound.root())
            all_native=native_base+(gain or 0)
        else:
            opening,_,_=direct_opening(positions,posting.normal.at(count).subroot,low,high,latest)
            tail=None
            if chosen=='mixed':
                hidden=hidden_range(count,tail_rank,stop-tail_rank,posting.bound.cut())
                tail=TailBlock(self.counted.open(key),count,posting.bound.root(),tail_rank,hidden)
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
