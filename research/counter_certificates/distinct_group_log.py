"""Keep one mutable terminal per distinct key and append finalized original rows at retirement."""

from copy import copy
from dataclasses import dataclass, replace
from struct import pack
from typing import NamedTuple

import age_hash_forest as tape
import birth_registry as births
from causal_graph_cells import Cut, H
from causal_graph_receipt import profile_wire
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from graph_issuances import State
from monotone_graph import Reader, field
import nested_postings as hist
from packed_digit_runs import require
from rank_page_cover import Directory
from registered_rows import Entry
from rfc_catalog_query import inclusion_path, verify_inclusion
import source_group_units as units
from vindex_history import digest, uint
import working_set_levels as live


def history_part(p,i,entry):
    return H(b'WDentry1',p.scope,pack('>Q',i),entry.wire())


def guard(p,previous,atom):
    return H(b'WDguard1',p.scope,pack('>Q',previous),atom)


def live_value(p,key,last,body,tip):
    return H(b'WDvalue1',p.scope,key.to_bytes(32,'big'),pack('>Q',last),body,tip)


def ended(p,following,next_first,value):
    return H(b'WDended1',p.scope,pack('>QQ',following,next_first),value)


def combined(p,roots):
    d,l,t,b=roots
    require(uint(d) and d<p.stride and all(map(digest,(l,t,b))),'invalid certified working-set roots')
    return H(b'WDheads1',p.scope,pack('>Q',d),l,t,b)


def initial(p):
    s=live.Suite(p.scope,p.bits)
    t=tape.Suite(p.scope)
    roots=0,s.root(0,0,s.nil),t.root(0,t.empty),births.EMPTY
    return State(0,combined(p,roots),replace(p.genesis,rows=0),TreeHash.empty)


def record(p,i,root,cut):
    return TreeHash.leaf(b'WDissue1'+p.scope+pack('>Q',i)+root+cut.wire())


def edge(node):
    """The last left sibling contains the immediately preceding raw occurrence."""
    left=[]
    while node.ref.count>1:
        a,node=node.children
        left.append(a.ref)
    if not left:
        return b''
    return node.ref.root+b''.join(r.encode() for r in left)


def right_edge(ref,wire,previous):
    if ref.count==1:
        require(wire==b'', 'extra singleton edge')
        return previous,ref.root
    r=Reader(wire)
    atom=r.take(32)
    size=ref.count
    left=[]
    while size>1:
        width=1<<((size-1).bit_length()-1)
        sibling=hist.Ref(r.number(8),r.number(8),r.number(8),r.take(32))
        require(sibling.count==width,'wrong original right-edge split')
        left.append(sibling)
        size-=width
    r.done()
    current=hist.Ref(ref.last,ref.last,1,atom)
    for sibling in reversed(left):
        current=hist.join(sibling,current)
    require(current==ref,'unbound latest original atom')
    return left[-1].last+1,atom


@dataclass(frozen=True,slots=True)
class Tip:
    last: int
    previous: int
    atom: bytes
    body: bytes
    guard: bytes
    value: bytes


def tip(p,i,entry,ref,wire,previous):
    before,raw=right_edge(ref,wire,previous)
    part=history_part(p,i,entry)
    short=guard(p,before,raw)
    return Tip(ref.last,before,raw,part,short,live_value(p,entry.key,ref.last,part,short))


class Verified(NamedTuple):
    rules: object
    current: State
    signed_size: int
    signed_root: bytes


@dataclass(frozen=True,slots=True)
class View:
    index: int
    root: bytes
    cut: Cut
    roots: tuple


class Archive:
    def __init__(self,p,tree,raw):
        self.p,self.tree,self.raw=p,tree,raw
        self.directory=live.Archive(live.Suite(p.scope,p.bits))
        self.retired=tape.Archive(tape.Suite(p.scope))
        self.births=births.Archive()
        self.history=Directory(TreeHash,True)
        self.states=[initial(p)]
        self.roots=[(0,self.directory.root,self.retired.root,self.births.root)]
        self.retirement_roots=[copy(self.retired)]
        self.saved_births={0:(0,copy(self.births))}
        self.rows,self.tips=[],[]
        self.first,self.terminals,self.retirements={},{},{}
        self.positions,self.ordinals,self.last_positions,self.group_nodes={},{},{},{}
        self.frames,self.steps,self.pending_start=[],[],0

    def append(self,frame,labels):
        old=self.states[-1].cut
        raw=self.raw[old.size:old.size+len(labels)]
        summary,nodes=manifest.make(self.p.policy,old.size,raw,labels,tree_catalogue=frame.journal[:8]==b'CPSRC002')
        return self.ingest(frame,summary,nodes)

    def ingest(self,frame,summary,nodes):
        p,state=self.p,self.states[-1]
        require(tuple((k,v.ref) for k,v in nodes)==summary.rows,'different original posting descriptors')
        peaks=manifest.starting_peaks(self.tree,state.cut.size)
        stamp,events=units.advance(p,state.cut,state.index+1,frame,summary,peaks)
        require(stamp.raw==self.tree.at(stamp.size).root and stamp.events<p.stride,'incorrect original grouped horizon')
        external,edges,created,newtips=[],[],[],[]
        added,removed,finalized,prior_ids={},[],[],[]
        for i, ((key,pos,unit),(k,node)) in enumerate(zip(events,nodes,strict=True),state.cut.events):
            require(k==key and node.ref.first==pos,'different original group order')
            old_id=self.terminals.get(key)
            if old_id is None:
                external.append(None)
                added[key]=pos
                e=Entry(key,1,pos,unit,p.start(key))
                previous=0
            else:
                old,previous_tip=self.rows[old_id],self.tips[old_id]
                require(old.key==key and old_id not in self.retirements and previous_tip.last<pos,
                        'incorrect previous terminal')
                previous=previous_tip.last+1
                external.append((old_id,old,previous_tip.last,previous_tip.guard))
                removed.append(previous_tip.value)
                finalized.append(ended(p,i+1,pos,previous_tip.value))
                prior_ids.append((old_id,i+1,pos))
                e=Entry(key,old.rank+1,pos,unit,old.chain(p))
            proof=edge(node)
            edges.append(proof)
            created.append(e)
            newtips.append(tip(p,i,e,node.ref,proof,previous))
        birth=copy(self.births)
        bp=birth.register_batch(p.scope,added)
        rt=copy(self.retired)
        rp=rt.batch([],finalized)
        locations,lp=self.directory.move(removed,[v.value for v in newtips])
        self.retired,self.births=rt,birth
        for j,(old_id,following,first) in enumerate(prior_ids,self.retirement_roots[-1].count):
            self.retirements[old_id]=(j,stamp.index,following,first)
        self.first.update(added)
        for i, (e,node) in enumerate(zip(created,(n for _,n in nodes),strict=True),state.cut.events):
            self.terminals[e.key]=i
            self.ordinals.setdefault(e.key,[]).append(i)
            self.positions.setdefault(e.key,[]).append(e.pos)
            self.last_positions.setdefault(e.key,[]).append(node.ref.last)
            self.group_nodes[e.key,e.pos]=node
        self.rows.extend(created);self.tips.extend(newtips)
        cut=Cut(stamp.size,stamp.events,stamp.events,stamp.raw,stamp.continuation,stamp.journal,stamp.tape)
        roots=(len(self.first),self.directory.root,rt.root,birth.root)
        root=combined(p,roots)
        self.history.append_leaf(record(p,stamp.index,root,cut))
        self.states.append(State(stamp.index,root,cut,self.history.root()))
        self.roots.append(roots)
        self.retirement_roots.append(copy(rt))
        self.saved_births[len(self.first).bit_length()]=stamp.index,copy(birth)
        self.frames.append((frame.journal,(peaks,summary),cut))
        self.steps.append((external,locations,edges,bp,lp,rp))
        return self.states[-1]

    def job(self,trust,first=None,last=None):
        a=self.pending_start if first is None else first
        b=self.states[-1].index if last is None else last
        require(self.pending_start<=a<b<=self.states[-1].index,'unavailable working-set source interval')
        where=slice(a-self.pending_start,b-self.pending_start)
        p,x,y=self.p,self.states[a],self.states[b]
        peaks=manifest.starting_peaks(self.history,a)
        raw=units.segment(p,trust,a,x.cut,self.frames[where])
        d,l,t,birth=self.roots[a]
        mode=trust.parts[2]
        data=[b'WDinput1',bytes([mode]),profile_wire(p,trust.origin.encode(),trust.raw_image),pack('>QQ',a,d),
              l,t,birth,x.cut.wire(),*peaks,field(raw)]
        for ext,locations,edges,bp,lp,rp in self.steps[where]:
            places=iter(locations)
            for old,rightmost in zip(ext,edges,strict=True):
                if old is None:
                    data.append(pack('>Q',(1<<64)-1))
                else:
                    i,e,last_raw,guard_hash=old
                    j,slot,_=next(places)
                    data.extend((pack('>QBQ',i,j,slot),e.wire(),pack('>Q',last_raw),guard_hash))
                data.extend((pack('>I',len(rightmost)),rightmost))
            require(next(places,None) is None,'unused live removal')
            for path in (bp,lp,rp):
                data.extend((pack('>I',len(path)),path))
        return b''.join(data),b'WDclaim1'+bytes([mode,p.bits])+p.scope+trust.raw_image+x.wire()+y.wire()

    def release_through(self,i):
        require(self.pending_start<=i<=self.states[-1].index,'invalid certified live prefix')
        n=i-self.pending_start
        del self.steps[:n]
        del self.frames[:n]
        self.pending_start=i

    def issued(self,i):
        s=self.states[i]
        path=inclusion_path(self.history.at(self.history.count),i-1) if i else ()
        return [i,*self.roots[i],s.cut.wire(),path]

    def birth_proofs(self,index,key):
        yield None,births.compact(key,self.births.open(key))
        n=self.roots[index][0]
        j,archive=self.saved_births[n.bit_length()]
        if archive.root!=self.births.root:
            cover=0 if archive.root==self.roots[index][3] else self.issued(j)
            yield cover,births.compact(key,archive.open(key))

    def proofs(self,index,i):
        """A live terminal or the same finalized cell in any genuine retirement-tape snapshot."""
        current=self.states[-1].index
        if i not in self.retirements:
            yield [0,self.directory.opening(self.tips[i].value)]
            return
        ordinal,death,following,next_first=self.retirements[i]
        for j in dict.fromkeys((current,index,death)):
            if j<death:continue
            value,path=self.retirement_roots[j].open(ordinal)
            require(value==ended(self.p,following,next_first,self.tips[i].value),'different recorded retirement')
            cover=None if j==current else 0 if j==index else self.issued(j)
            yield [1,ordinal,following,next_first,cover,path]


def verify_source(trust,image,receipts,host,signed,sumdb=None):
    p,mode=trust.rules(),trust.parts[2]
    current=initial(p)
    require(receipts,'missing live-directory source cover')
    for f in receipts:
        r=Reader(verified_journal(host,image,f))
        require(r.take(8)==b'WDclaim1' and r.number(1)==mode and r.number(1)==p.bits and r.take(32)==p.scope
                and r.take(32)==trust.raw_image,'unapproved live-directory source or profile')
        a,b=State.parse(r),State.parse(r)
        r.done()
        require(a==current and a.index<b.index<p.stride,'nonconsecutive working-set source')
        current=b
    n,root=signed_link(trust.origin,signed,current.cut,sumdb)
    return Verified(p,current,n,root)


def at(source,i,d,l,t,b,wire,path):
    p,last,_,_=source
    require(uint(i) and i<=last.index,'unknown working-set issuance')
    roots=(d,l,t,b)
    root,cut=combined(p,roots),Cut.parse(wire)
    require(d<=cut.events==cut.rows,'impossible live population')
    if i:
        verify_inclusion(last.index,i-1,record(p,i,root,cut),last.history,tuple(path))
    else:
        g=initial(p)
        require(g.root==root and g.cut==cut and not path,'different working-set genesis')
    return View(i,root,cut,roots)
