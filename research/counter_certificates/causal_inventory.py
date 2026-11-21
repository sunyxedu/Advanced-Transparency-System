"""Stream checked raw occurrences into created/consumed row accumulators without old-directory lookups."""

from bisect import bisect_right
from dataclasses import dataclass
from struct import pack

import checkpoint_manifest as manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import hash_row_forest as hashes
import lifetime_quotients as life
import nested_postings as posting
from packed_digit_runs import require
import rfc_source_batch as raw_batch
from vindex_history import digest, uint
import versioned_slot_log as mapped
from word_trie_locator import WordTrie


@dataclass(frozen=True,slots=True)
class Row:
    ordinal: int
    key: int | None
    successor: int | None
    count: int
    last: int | None
    leaf: bytes | None
    chain: bytes
    postings: bytes

    def wire(self):
        return caps.encode([self.ordinal,mapped.key_bytes(self.key),mapped.key_bytes(self.successor),
                            self.count,self.last,self.leaf,self.chain,self.postings])

    @classmethod
    def parse(cls,body,limit):
        v=caps.decode(body)
        require(type(v) is list and len(v)==8 and uint(v[0]) and v[0]<limit and uint(v[3]) and
                digest(v[6]) and digest(v[7]),"invalid produced inventory row")
        key,succ=mapped.key_value(v[1]),mapped.key_value(v[2])
        require((key is None or succ is None or key<succ) and
                ((key is None and v[3]==0 and v[4] is None and v[5] is None) or
                 (key is not None and v[3]>0 and uint(v[4]) and digest(v[5]))),"invalid key, gap or event head")
        return cls(v[0],key,succ,*v[3:])


@dataclass(frozen=True,slots=True)
class State:
    size: int
    raw: bytes
    continuation: bytes
    produced: int
    consumed: int
    made: bytes
    spent: bytes

    def wire(self,p):
        return caps.encode([p.context,self.size,self.raw,self.continuation,self.produced,self.consumed,self.made,self.spent])


@dataclass(frozen=True,slots=True)
class Cut:
    state: State
    history: hashes.Pin

    def anchor(self,p):
        wire=caps.encode([self.state.wire(p),self.history.count,self.history.root])
        return life.Anchor(self.state.size,wire,self.state.made,self.state.spent)


class Profile:
    def __init__(self,origin,policy,initial_vm,source_identity,group,horizon,*,representative_bits=256,challenge_bits=128):
        require(type(origin) is bytes and all(map(digest,(policy,initial_vm,source_identity))) and uint(horizon) and
                0<horizon<(1<<31)-1,"invalid causal source profile")
        base=caps.hashed(b"CI-src01",origin,policy,initial_vm,source_identity,pack(">Q",horizon))
        self.seal=life.Profile(group,base,representative_bits=representative_bits,challenge_bits=challenge_bits)
        self.policy,self.initial_vm,self.horizon,self.context=policy,initial_vm,horizon,self.seal.context
        self.trace=hashes.Profile(None,caps.hashed(b"CI-cuts1",self.context),horizon+1)

    def posts(self,key):
        return hashes.Profile(None,caps.hashed(b"CI-post1",self.context,mapped.key_bytes(key)),self.horizon)

    def start(self,key):
        return caps.hashed(b"CI-start",self.context,mapped.key_bytes(key))

    def sentinel(self):
        return Row(0,None,None,0,None,None,caps.hashed(b"CI-empty-chain",self.context),caps.hashed(b"CI-empty-post",self.context))

    def genesis(self):
        be=self.seal.be
        made=pow(be.base,self.factor(self.sentinel()),be.modulus)
        return State(0,TreeHash.empty,self.initial_vm,1,0,be.wire(made),be.wire(be.base))

    def factor(self,row):
        return self.seal.representative(row.wire())

    def state_leaf(self,state):
        return caps.hashed(b"CI-issued",self.context,state.wire(self))

    def initial_cut(self):
        state=self.genesis()
        tree=hashes.Archive(self.trace)
        pin,_=tree.append(self.state_leaf(state))
        return Cut(state,pin)

    def event(self,key,rank,pos,leaf,previous):
        chain=caps.hashed(b"CI-chain",self.context,mapped.key_bytes(key),pack(">QQ",rank,pos),leaf,previous)
        return [rank,pos,leaf,chain]

    def event_leaf(self,key,event):
        return caps.hashed(b"CI-event",self.context,mapped.key_bytes(key),caps.encode(event))

    def valid(self,cut):
        require(isinstance(cut,State) and uint(cut.size) and cut.size<=self.horizon and digest(cut.raw) and
                digest(cut.continuation) and uint(cut.produced) and uint(cut.consumed) and cut.produced>cut.consumed,
                "invalid causal source checkpoint")
        self.seal.be.unit(cut.made)
        self.seal.be.unit(cut.spent)


def update(p,old,key,pos,leaf,ordinal,extend):
    require(old.ordinal<ordinal and ordinal+1<1<<64,"reference to a future row")
    same=old.key==key
    require(same or (old.key is None or old.key<key) and (old.successor is None or key<old.successor),
            "claimed prior row does not cover the mapped key")
    require(not same or old.last<pos,"out-of-order key event")
    rank=old.count+1 if same else 1
    h=p.posts(key)
    before=hashes.Pin(old.count,old.postings) if same else h.pin(0,h.end)
    event=p.event(key,rank,pos,leaf,old.chain if same else p.start(key))
    root=extend(h,before,p.event_leaf(key,event))
    require(root.count==rank,"wrong occurrence increment")
    new=Row(ordinal if same else ordinal+1,key,old.successor,rank,pos,leaf,event[3],root.root)
    if same:
        return [new],event
    repaired=Row(ordinal,old.key,key,old.count,old.last,old.leaf,old.chain,old.postings)
    return [repaired,new],event


def walk_source(p, old, frame, packet, visit):
    """Check the original chronology and all policy occurrence groups while visiting their rows."""
    return walk_source_fields(p, old, frame, caps.decode(packet), visit)


def walk_source_fields(p, old, frame, v, visit):
    require(type(v) is list and len(v)==3 and type(v[1]) is list and type(v[2]) is list,"invalid inventory source packet")
    inputs,peaks,groups=v
    src=mapped.manifest_rows(p,old,frame,inputs)
    require(len(groups)==len(src.rows) and all(map(digest,peaks)),"incorrect source groups or frontier")
    raw=raw_batch.append(old.size,old.raw,tuple(peaks),src.count,raw_batch.phase(old.size,src.count),src.roots)
    for (key,ref),items in zip(src.rows,groups,strict=True):
        require(type(items) is list and len(items)==ref.count,"wrong source group length")
        stack=[]
        for j,item in enumerate(items):
            require(type(item) is list and len(item)==4 and uint(item[0]) and old.size<=item[0]<old.size+src.count
                    and digest(item[1]) and type(item[2]) is bytes,"malformed original incidence")
            pos,leaf,previous,proof=item
            posting.carry(j,stack,posting.atom(pos,leaf),posting.join)
            visit(key, pos, leaf, previous, proof, old.size + src.count)
        require(posting.fold(stack,posting.join)==ref,"claimed occurrences differ from the verified raw mapping")
    return old.size + src.count, raw


def verify(p,old,frame,packet):
    """This local relation checks the proposal. Its causal validity additionally needs a seal."""
    p.valid(old)
    be=p.seal.be
    made,spent=be.unit(old.made),be.unit(old.spent)
    ordinal,consumed=old.produced,old.consumed

    def visit(key, pos, leaf, previous, proof, end):
        nonlocal made, spent, ordinal, consumed
        row=Row.parse(previous,ordinal)
        changed,_=update(p,row,key,pos,leaf,ordinal,lambda h,b,v:hashes.advance(h,b,v,proof))
        spent=pow(spent,p.factor(row),be.modulus)
        for output in changed:
            made=pow(made,p.factor(output),be.modulus)
        ordinal+=len(changed); consumed+=1

    size, raw = walk_source(p, old, frame, packet, visit)
    result=State(size,raw,frame.after,ordinal,consumed,be.wire(made),be.wire(spent))
    p.valid(result)
    return result


def verify_trace(p,old,frame,packet):
    wire=caps.decode(packet)
    require(isinstance(old,Cut) and type(wire) is list and len(wire)==2,"incorrect source/issuance transition")
    state=verify(p,old.state,frame,wire[0])
    return Cut(state,hashes.advance(p.trace,old.history,p.state_leaf(state),wire[1]))


def check_past(p,old,new,packet):
    require(isinstance(old,Cut) and isinstance(new,Cut) and old.state.size<=new.state.size
            and (old.state.size!=new.state.size or old==new) and 0<old.history.count<=new.history.count,
            "wrong issuance endpoints")
    wire=caps.decode(packet)
    require(type(wire) is list and len(wire)==2,"incorrect past issuance proof")
    hashes.check_consistency(p.trace,old.history,new.history,wire[0])
    require(hashes.read(p.trace,new.history,old.history.count-1,wire[1])==p.state_leaf(old.state),"different earlier issuer state")


class Archive:
    def __init__(self,p,raw_tree,records):
        self.p,self.raw_tree,self.records=p,raw_tree,records
        self.state=p.genesis()
        self.states=[self.state]
        self.history=hashes.Archive(p.trace)
        first,_=self.history.append(p.state_leaf(self.state))
        self.cuts=[Cut(self.state,first)]
        self.trace_packets=[]
        self.packets=[]
        self.failed=False
        sentinel=p.sentinel()
        self.live={None:sentinel}
        self.rows=[sentinel]
        self.born=[0]; self.died=[None]; self.factors=[p.factor(sentinel)]
        self.lookup=WordTrie(256,7103,64)
        self.postings,self.events,self.positions={},{},{}
        self.per_key={None:[(0,0)]}

    def append(self,frame,labels):
        require(not self.failed,"cannot extend an incomplete writer")
        try:
            return self._append(frame,labels)
        except Exception:
            self.failed=True
            raise

    def _append(self,frame,labels):
        p,old=self.p,self.state
        end=old.size+len(labels)
        raw=self.records[old.size:end]
        src,_=manifest.make(p.policy,old.size,raw,labels,tree_catalogue=True)
        inputs=[src.count,list(src.roots),[[mapped.key_bytes(k),ref.encode()] for k,ref in src.rows]]
        mapped.manifest_rows(p,old,frame,inputs)
        ordered={}
        for j,(record,names) in enumerate(zip(raw,labels,strict=True)):
            for name in set(names):
                ordered.setdefault(route(name),[]).append((old.size+j,TreeHash.leaf(record)))
        require(ordered.keys()=={k for k,_ in src.rows},"different real source keys")
        groups=[]
        for key,_ in src.rows:
            items=[]
            for pos,leaf in ordered[key]:
                location=self.lookup.locate(key)
                located=location.found or location.pred
                previous=self.live[located.value if located else None]
                proofs=[]
                def extend(h,before,value):
                    if key not in self.postings:
                        self.postings[key]=hashes.Archive(h)
                        self.events[key],self.positions[key]=[],[]
                    tree=self.postings[key]
                    require(tree.cuts[-1]==before,"different previous occurrence root")
                    pin,proof=tree.append(value)
                    proofs.append(proof)
                    return pin
                changes,event=update(p,previous,key,pos,leaf,len(self.rows),extend)
                if location.found is None:
                    self.lookup.insert(key,key,location)
                require(self.died[previous.ordinal] is None,"reused genuine inventory row")
                self.died[previous.ordinal]=end
                for row in changes:
                    require(row.ordinal==len(self.rows),"reused creation ordinal")
                    self.rows.append(row); self.born.append(end); self.died.append(None); self.factors.append(p.factor(row))
                    self.live[row.key]=row
                    history=self.per_key.setdefault(row.key,[])
                    if history and history[-1][0]==end:
                        history[-1]=(end,row.ordinal)
                    else:
                        history.append((end,row.ordinal))
                self.events[key].append(event); self.positions[key].append(pos)
                items.append([pos,leaf,previous.wire(),proofs[0]])
            groups.append(items)
        packet=caps.encode([inputs,list(manifest.starting_peaks(self.raw_tree,old.size)),groups])
        new=verify(p,old,frame,packet)
        require(new.raw==self.raw_tree.at(end).root and new.produced==len(self.rows),"different authentic original cut")
        self.state=new; self.states.append(new); self.packets.append(packet)
        pin,proof=self.history.append(p.state_leaf(new))
        self.cuts.append(Cut(new,pin))
        self.trace_packets.append(caps.encode([packet,proof]))
        return packet

    def past(self,i,j):
        require(0<=i<=j<len(self.cuts),"unknown issuance")
        first,last=self.cuts[i].history.count,self.cuts[j].history.count
        return caps.encode([self.history.consistency(first,last),self.history.opening(last,first-1)])

    def lives(self):
        return [life.Life(a,b,f) for a,b,f in zip(self.born,self.died,self.factors,strict=True)]

    def live_at(self,t):
        require(any(c.size==t for c in self.states),"unpublished inventory cutoff")
        out={}
        for key,history in self.per_key.items():
            j=bisect_right(history,(t,1<<64))
            if j:
                out[key]=self.rows[history[j-1][1]]
        return out
