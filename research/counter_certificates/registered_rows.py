"""Register each key once; retain exactly one successor-stamped occurrence per original emission."""

from copy import copy
from dataclasses import dataclass, replace
from struct import pack, unpack
from typing import NamedTuple

import age_hash_forest as forest
import birth_registry as registry
from causal_graph_cells import Cut, H
from causal_graph_receipt import profile_wire, source_segment
from causal_graph_source import Stamp, consume, inputs
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from graph_issuances import State
from monotone_graph import Reader, field
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path, verify_inclusion
from single_posting_merkle import EMPTY
from vindex_history import digest, uint


@dataclass(frozen=True, slots=True)
class Entry:
    key: int
    rank: int
    pos: int
    leaf: bytes
    prior: bytes
    following: int = 0  # New ordinal plus one, reserved zero for a live occurrence.

    def wire(self):
        return self.key.to_bytes(32,'big')+pack('>QQQ',self.rank,self.pos,self.following)+self.leaf+self.prior

    @classmethod
    def parse(cls, wire):
        require(type(wire) is bytes and len(wire)==120, 'incorrect original occurrence wire')
        rank,pos,following=unpack('>QQQ',wire[32:56])
        require(rank>0,'incorrect original rank')
        return cls(int.from_bytes(wire[:32],'big'),rank,pos,wire[56:88],wire[88:],following)

    def tag(self, p):
        return H(b'BRleaf01',p.scope,self.wire())

    def chain(self, p):
        return p.event(self.key,self.rank,self.pos,self.leaf,self.prior)[3]


@dataclass(frozen=True, slots=True)
class View:
    index: int
    root: bytes
    cut: Cut
    row_root: bytes
    birth_root: bytes


class VerifiedSource(NamedTuple):
    policy: object
    terminal: State
    signed_size: int
    signed_root: bytes


class VerifiedGroupSource(VerifiedSource):
    """The native leaves open original group descriptors; the inner posting evidence authenticates raw bytes."""
    __slots__=()


def combined(p, rows, births):
    require(digest(rows) and digest(births),'invalid native roots')
    return H(b'BRheads1',p.scope,rows,births)


def genesis(p):
    s=forest.Suite(p.scope)
    return State(0,combined(p,s.root(0,s.empty),EMPTY),replace(p.genesis,rows=0),TreeHash.empty)


def issued_leaf(p,i,root,cut):
    return TreeHash.leaf(b'BRissue1'+p.scope+pack('>Q',i)+root+cut.wire())


def replay(p, old, stamp, events, ids, external, insertions, birth_root, *, joint=None):
    require(len(events)==len(ids) and stamp.events==old.events+len(events) and old.events==old.rows
            and stamp.events < p.stride and old.size<stamp.size, 'different original occurrence interval')
    fresh, spent, changes = [], {}, []
    proofs=iter(insertions)
    new_keys={}
    for (key,pos,leaf), prior in zip(events,ids,strict=True):
        ordinal=old.events+len(fresh)
        require(old.size <= pos < stamp.size and digest(leaf),'different original raw position')
        if prior is None:
            if joint is None:
                proof=next(proofs,None)
                require(proof is not None,'missing first-registration proof')
                birth_root=registry.insert(p.scope,birth_root,key,pos,proof)
            else:
                require(key not in new_keys,'creation of the same key twice')
                new_keys[key]=pos
            item=Entry(key,1,pos,leaf,p.start(key))
        else:
            require(uint(prior) and prior < ordinal,'missing earlier occurrence')
            if prior < old.events:
                require(prior in external and prior not in spent,'missing or repeated old occurrence')
                last=external[prior]
                require(last.pos<old.size,'future external occurrence')
            else:
                last=fresh[prior-old.events]
            require(not last.following and last.key==key and last.pos<pos and uint(last.rank+1),'incorrect live key or rank')
            item=Entry(key,last.rank+1,pos,leaf,last.chain(p))
            marked=replace(last,following=ordinal+1)
            if prior < old.events:
                spent[prior]=marked
                changes.append((prior,last.tag(p),marked.tag(p)))
            else:
                fresh[prior-old.events]=marked
        fresh.append(item)
    require(len(spent)==len(external) and next(proofs,None) is None,'unused source evidence')
    if joint is not None:
        birth_root=registry.insert_batch(p.scope,birth_root,new_keys,joint)
    cut=Cut(stamp.size,stamp.events,stamp.events,stamp.raw,stamp.continuation,stamp.journal,stamp.tape)
    return cut, birth_root, changes, spent, fresh


class Archive:
    def __init__(self,p,tree,raw,*,grouped=False,joint_births=False):
        self.p,self.tree,self.raw=p,tree,raw
        self.grouped=grouped
        self.joint_births=joint_births
        self.store=forest.Archive(forest.Suite(p.scope))
        self.births=registry.Archive()
        self.history=Directory(TreeHash,True)
        self.states=[genesis(p)]
        self.roots=[(self.store.root,self.births.root)]
        self.birth_counts=[0]
        self.saved_births={0:(0,copy(self.births))}
        self.saved_rows={0:(0,copy(self.store))}
        self.rows,self.first,self.live=[],{},{}
        self.positions,self.ordinals={},{}
        self.frames,self.steps,self.pending_start=[],[],0

    def append(self,frame,labels):
        p,state=self.p,self.states[-1]
        old=state.cut
        previous=Stamp.from_cut(state.index,old)
        src=inputs(p,previous,frame,self.tree,self.raw[old.size:old.size+len(labels)],labels)
        stamp,events=consume(p,previous,frame,src)
        require(self.tree.at(stamp.size).root==stamp.raw,'different original raw state')
        return self.apply_units(frame,src,stamp,events)

    def apply_units(self,frame,src,stamp,events):
        p,state=self.p,self.states[-1]
        old=state.cut
        births=copy(self.births)
        ids,insertions,external,added,heads=[],[],{},{},{}
        for j,(k,pos,_) in enumerate(events,old.events):
            prior=heads.get(k,self.live.get(k))
            if prior is None:
                if not self.joint_births:
                    insertions.append(births.register(p.scope,k,pos))
                added[k]=pos
            elif prior<old.events:
                external[prior]=self.rows[prior]
            ids.append(prior)
            heads[k]=j
        joint=births.register_batch(p.scope,added) if self.joint_births else None
        cut,birth_root,changes,spent,fresh=replay(p,old,stamp,events,ids,external,insertions,self.births.root,joint=joint)
        require(birth_root==births.root,'different first-position index')
        additions=[item.tag(p) for item in fresh]
        proof=self.store.batch(changes,additions)
        require(self.store.suite.verify_batch(self.roots[-1][0],old.events,changes,additions,proof)==self.store.root,
                'different original occurrence root')
        for i,v in spent.items():
            self.rows[i]=v
        self.rows.extend(fresh)
        self.live.update(heads)
        self.first.update(added)
        self.births=births
        for j,(k,pos,_) in enumerate(events,old.events):
            self.positions.setdefault(k,[]).append(pos)
            self.ordinals.setdefault(k,[]).append(j)
        root=combined(p,self.store.root,birth_root)
        self.history.append_leaf(issued_leaf(p,stamp.index,root,cut))
        self.states.append(State(stamp.index,root,cut,self.history.root()))
        self.roots.append((self.store.root,birth_root))
        self.birth_counts.append(len(self.first))
        self.saved_births[len(self.first).bit_length()] = stamp.index,copy(self.births)
        self.saved_rows[self.store.count.bit_length()] = stamp.index,copy(self.store)
        self.frames.append((frame.journal,src,cut))
        self.steps.append((ids,external,insertions,joint,proof))
        return self.states[-1]

    def job(self,trust,first=None,last=None):
        a=self.pending_start if first is None else first
        b=self.states[-1].index if last is None else last
        require(self.pending_start<=a<b<=self.states[-1].index,'unavailable original source interval')
        area=slice(a-self.pending_start,b-self.pending_start)
        p,x,y=self.p,self.states[a],self.states[b]
        peaks=[]
        offset=0
        for k in reversed(range(a.bit_length())):
            if a>>k&1:
                peaks.append(self.history.at(a).subroot(offset,1<<k))
                offset+=1<<k
        mode=trust.parts[2]
        if self.grouped:
            from source_group_units import segment as grouped_segment
            raw=grouped_segment(p,trust,a,x.cut,self.frames[area])
        else:
            raw,_=source_segment(p,trust.origin.encode(),trust.raw_image,mode,a,x.cut,self.frames[area])
        kind=b'BG' if self.grouped else b'BR'
        version=b'2' if self.joint_births else b'1'
        data=[kind+b'input'+version,bytes([mode]),profile_wire(p,trust.origin.encode(),trust.raw_image),pack('>Q',a),
              *self.roots[a],x.cut.wire(),*peaks,field(raw)]
        for ids,external,insertions,joint,proof in self.steps[area]:
            data.append(pack('>I',len(external)))
            for i in sorted(external):
                data.extend((pack('>Q',i),external[i].wire()))
            it=iter(insertions)
            for i in ids:
                data.append(pack('>Q',i if i is not None else (1<<64)-1))
                if i is None and joint is None:
                    data.append(field(next(it)))
            if joint is not None:
                data.extend((pack('>I',len(joint)),joint))
            data.extend((pack('>I',len(proof)),proof))
        tag=kind+b'claim'+version
        return b''.join(data), tag+bytes([mode,p.bits])+p.scope+trust.raw_image+x.wire()+y.wire()

    def release_through(self,i):
        require(self.pending_start<=i<=self.states[-1].index,'invalid released source horizon')
        n=i-self.pending_start
        del self.steps[:n]
        del self.frames[:n]
        self.pending_start=i

    def issued(self,i):
        s=self.states[i]
        path=inclusion_path(self.history.at(self.history.count),i-1) if i else ()
        return [i,*self.roots[i],s.cut.wire(),path]

    def anchors(self,i,birth):
        """Each growth bin keeps its last native state. Complete copies across bins take linear space."""
        current = self.states[-1].index
        now = self.births if birth else self.store
        yield 0,current,now
        count = self.birth_counts[i] if birth else self.states[i].cut.events
        saved = self.saved_births if birth else self.saved_rows
        j,archive = saved[count.bit_length()]
        component = 1 if birth else 0
        if self.roots[i][component] == self.roots[j][component]:
            if self.roots[i][component] != self.roots[current][component]:
                yield 4,i,archive
        elif j != current:
            require(i < j, 'growth anchor precedes the original issuance')
            yield 8,j,archive


def verify_source(trust,image,receipts,host,signed,sumdb=None,*,grouped=False,joint_births=False):
    p,mode=trust.rules(),trust.parts[2]
    cur=genesis(p)
    require(receipts,'missing registered occurrence source')
    for f in receipts:
        r=Reader(verified_journal(host,image,f))
        tag=(b'BGclaim' if grouped else b'BRclaim')+(b'2' if joint_births else b'1')
        require(r.take(8)==tag and r.number(1)==mode and r.number(1)==p.bits and
                r.take(32)==p.scope and r.take(32)==trust.raw_image,'unapproved registration or occurrence mapper')
        old,new=State.parse(r),State.parse(r)
        r.done()
        require(old==cur and old.index<new.index<p.stride,'nonconsecutive registration history')
        cur=new
    n,raw=signed_link(trust.origin,signed,cur.cut,sumdb)
    return (VerifiedGroupSource if grouped else VerifiedSource)(p,cur,n,raw)


def at(source,i,rows,births,wire,path):
    p,last,_,_=source
    require(uint(i) and i<=last.index,'unknown birth-map issuance')
    root,cut=combined(p,rows,births),Cut.parse(wire)
    if i:
        verify_inclusion(last.index,i-1,issued_leaf(p,i,root,cut),last.history,tuple(path))
    else:
        g=genesis(p)
        require(root==g.root and cut==g.cut and not path,'different birth-map genesis')
    return View(i,root,cut,rows,births)
