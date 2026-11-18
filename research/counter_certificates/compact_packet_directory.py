"""Materialize a packet routing page only at a genuine divergence of full keys."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import packet_directory as pd
import packet_runs as runs
from balance_radix import Head
from hash_replay_batch import digest
from packed_digit_runs import require
from vindex_history import window


@dataclass(frozen=True, slots=True)
class Leaf:
    key: int
    head: Head

    def encode(self):
        return b"\1"+self.key.to_bytes(32,"big")+self.head.encode()[1:]


@dataclass(frozen=True, slots=True)
class Fork:
    level: int
    start: int
    table: bytes

    def encode(self):
        return b"\2"+pack(">H",self.level)+self.start.to_bytes(32,"big")+self.table


def seal(desc):
    return pd.NO_TARGET if desc is None else sha256(b"PDLOC001"+desc.encode()).digest()


def prefix(profile,key,level):
    shift = (profile.depth-level)*profile.bits
    return (key >> shift) << shift


def validate(profile, first, start, desc):
    if desc is None:
        return
    if type(desc) is Leaf:
        require(type(desc.head) is Head,"invalid compressed posting head")
        desc.head.encode()
        point = desc.key
    else:
        require(type(desc) is Fork and type(desc.level) is int and first <= desc.level < profile.depth
                and type(desc.start) is int and prefix(profile,desc.start,desc.level)==desc.start and
                digest(desc.table) and desc.table != pd.NO_TARGET,"invalid compressed packet fork")
        point = desc.start
    require(type(point) is int and 0 <= point < 1 << profile.width and prefix(profile,point,first)==start,
            "packet descriptor outside routed prefix")


def location(profile,first,start,old,packet):
    validate(profile,first,start,old)
    require(len(packet)==profile.geometry.limit and all(x.order<y.order for x,y in zip(packet,packet[1:])),
            "unordered compressed input")
    lo,hi = packet[0].key,packet[-1].key
    require(0 <= lo <= hi < 1 << profile.width and prefix(profile,lo,first)==start==prefix(profile,hi,first),
            "packet delivered to wrong prefix")
    if old is not None:
        prev = old.key if type(old) is Leaf else old.start
        lo,hi = min(lo,prev),max(hi,prev)
    level = profile.depth
    if lo != hi:
        level -= 1+((lo ^ hi).bit_length()-1)//profile.bits
    if type(old) is Fork:
        level = min(level,old.level)
    require(level>=first,"invalid branching position")
    return level,prefix(profile,lo,level)


@dataclass(frozen=True, slots=True)
class Call:
    old: object
    body: object


def check_call(profile,first,start,target,packet,proof):
    require(type(proof) is Call,"missing compressed invocation")
    old, body = proof.old,proof.body
    validate(profile,first,start,old)
    require(seal(old)==target,"wrong previous packet subtree")
    level,base = location(profile,first,start,old,packet)
    if level == profile.depth:
        prior = old.head if old is not None else None
        head = pd.updated_head(pd.head_root(prior),packet,body)
        return seal(Leaf(base,head))
    if type(old) is Fork and old.level == level:
        previous = old.table
    else:
        entries = ()
        if old is not None:
            point = old.key if type(old) is Leaf else old.start
            entries = ((profile.slot(point,level),pd.Cell(runs.EMPTY,target)),)
        previous = pd.page(entries,profile.arity(level),profile.geometry.limit)[0].root()
    def deliver(slot,prior,child,call):
        return check_call(profile,level+1,prefix(profile,child[0].key,level+1),prior,child,call)
    after = pd.process_page(profile,level,previous,packet,body,deliver)
    return seal(Fork(level,base,after))


def update(profile,state,row,witness):
    require(type(state) is pd.State and type(witness) is pd.Write and type(row) is runs.Row and
            0 <= row.key < 1 << profile.width,"invalid compressed incidence")
    queue,packet = runs.append(profile.geometry,state.incoming,row,witness.carry)
    root = state.root
    if packet is None:
        require(witness.batch is None,"unexpected compressed batch")
    else:
        root = check_call(profile,0,0,root,packet,witness.batch)
    return pd.State(queue,root)


@dataclass(frozen=True, slots=True)
class Visit:
    desc: object
    page: object


def read(profile,state,size,key,low,high,latest,evidence):
    window(0,size,low,high,latest)
    require(type(evidence) is pd.Evidence and type(evidence.levels) is tuple and
            len(evidence.levels)<=profile.depth+1 and type(key) is int and
            0 <= key < 1 << profile.width,"invalid compressed historical query")
    first,start,target = 0,0,state.root
    chunks = [runs.verify_query(profile.geometry,state.incoming,key,low,high,latest,evidence.incoming)]
    used_posting = False
    for visit in evidence.levels:
        require(type(visit) is Visit and visit.desc is not None and target != pd.NO_TARGET,
                "unexpected compressed visit")
        desc = visit.desc
        validate(profile,first,start,desc)
        require(seal(desc)==target,"wrong routed descriptor")
        if type(desc) is Fork and prefix(profile,key,desc.level)==desc.start:
            target,rows = pd.lookup_page(profile,desc.level,desc.table,visit.page,key,low,high,latest)
            chunks.append(rows)
            first,start = desc.level+1,prefix(profile,key,desc.level+1)
        else:
            require(visit.page is None,"irrelevant page opening")
            target = pd.NO_TARGET
            if type(desc) is Leaf and desc.key == key:
                chunks.append(pd.finalized(size,key,low,high,latest,pd.head_root(desc.head),evidence.finalized))
                used_posting = True
    require(target==pd.NO_TARGET and (used_posting or evidence.finalized is None),
            "incomplete routed path or unexpected posting")
    return pd.ordered_answer(chunks,latest)


class Archive(pd.Archive):
    def __init__(self,profile):
        super().__init__(profile)
        self.top = None
        self.children = {}

    def receive(self,level,prefix_key,packet):
        desc,proof = self.rewrite(level,prefix_key,self.top,packet)
        self.top = desc
        return seal(desc),proof

    def rewrite(self,first,start,old,packet):
        p = self.profile
        level,base = location(p,first,start,old,packet)
        if level == p.depth:
            _,body = self.finish(base,packet)
            posting = self.postings[base]
            head = Head(posting.positions[-1]+1,len(posting.positions),posting.belt.root)
            return Leaf(base,head),Call(old,body)
        at = (level,base)
        if type(old) is not Fork or old.level != level:
            require(at not in self.pages,"duplicate compressed fork")
            node,children = pd.Page(),{}
            self.pages[at],self.children[at] = node,children
            if old is not None:
                sample = old.key if type(old) is Leaf else old.start
                slot = p.slot(sample,level)
                node.targets[slot] = seal(old)
                node.queues[slot] = runs.Archive(p.geometry)
                children[slot] = old
        else:
            node,children = self.pages[at],self.children[at]
        def deliver(slot,child):
            desc,proof = self.rewrite(level+1,prefix(p,child[0].key,level+1),children.get(slot),child)
            children[slot] = desc
            return seal(desc),proof
        root,body = node.receive(p,level,packet,deliver)
        return Fork(level,base,root),Call(old,body)

    def open(self,key,lo,hi,latest):
        p = self.profile
        top = self.incoming.open(key,lo,hi,latest)
        visits,desc,posting = [],self.top,None
        while desc is not None:
            if type(desc) is Fork and prefix(p,key,desc.level)==desc.start:
                at = (desc.level,desc.start)
                slot = p.slot(key,desc.level)
                view,_ = self.pages[at].opening(slot,key,lo,hi,latest)
                visits.append(Visit(desc,view))
                desc = self.children[at].get(slot)
            else:
                visits.append(Visit(desc,None))
                if type(desc) is Leaf and desc.key == key:
                    posting = self.posting_window(key,lo,hi,latest)
                break
        return pd.Evidence(top,tuple(visits),posting)
