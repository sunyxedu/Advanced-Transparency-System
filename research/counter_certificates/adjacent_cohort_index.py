"""Authenticate allocation of short birth IDs and live posting groups from true adjacent key gaps."""

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
import sqlite3

from cochange_merkle_map import EMPTY,Ref,Session
from cochange_posting_index import refine_partition
from ct_semantic_index import varint
from ownerless_cochange import Locator
from packed_digit_runs import require
from vindex_history import digest,uint


def route(k):
    require(type(k) is int and 0<=k<1<<256,'invalid original key')
    return k.to_bytes(32,'big')


def boundary(k):
    return b'\x00' if k is None else bytes([1])+route(k)


def row(k,after,head):
    require(digest(head) and (after is None or k<after),'invalid registered key row')
    return sha256(b'CArow01'+route(k)+boundary(after)+head).digest()


def native_ref(ref):
    return varint(ref.count)+bytes([ref.height])+ref.digest


class SmallSession(Session):
    def __init__(self,*,node_cache=None,row_cache=None,**args):
        super().__init__(**args)
        self.blocks = self.all_blocks = self.row_calls = self.row_hashes = 0
        self.node_cache,self.row_cache = node_cache,row_cache

    def reference(self,left,key,value,right):
        require(uint(key) and type(value) is bytes and len(value) in (32,41) and abs(left.height-right.height)<=1,
                'incorrect short-ID native edit')
        tagged = bytes([0])+value if len(value)==32 else bytes([1])+native_ref(Ref.read(value))
        data = b'CAv1'+native_ref(left)+varint(key)+tagged+native_ref(right)
        blocks = (len(data)+72)//64
        self.all_blocks += blocks
        term = left,key,value,right
        if self.node_cache is not None and term in self.node_cache:
            return self.node_cache[term]
        self.blocks += blocks
        ref = Ref(1+left.count+right.count,1+max(left.height,right.height),sha256(data).digest())
        if self.node_cache is not None:
            self.node_cache[term] = ref
        return ref

    def bound(self,k,after,head):
        self.row_calls += 1
        term = k,after,head
        if self.row_cache is not None and term in self.row_cache:
            return self.row_cache[term]
        self.row_hashes += 1
        value = row(k,after,head)
        if self.row_cache is not None:
            self.row_cache[term] = value
        return value


@dataclass(frozen=True,slots=True)
class State:
    count: int
    minimum: object
    groups: Ref

    def root(self):
        return sha256(b'CAroot01'+varint(self.count)+boundary(self.minimum)+native_ref(self.groups)).digest()


def fixed_members(session,top,rows,hints):
    """Update existing IDs without allowing these changes to refine the partition."""
    by_group = defaultdict(list)
    for (slot,old,new),g in zip(rows,hints,strict=True):
        require(uint(slot) and uint(g) and g<top.count and digest(old) and digest(new),'incorrect old slot')
        by_group[g].append((slot,old,new))
    ids = sorted(by_group)
    refs = session.find_many(top,ids)
    changed = []
    for g in ids:
        require(refs[g] is not None,'unknown previous group')
        result = session.replace(Ref.read(refs[g]),sorted(by_group[g]))
        changed.append((g,refs[g],result.wire()))
    return session.replace(top,changed)


def update(session,state,edits,split,descriptors,predecessors):
    require(type(split) is int and split in (0,1),'invalid refinement decision')
    updates = {k:(old,new) for k,old,new in edits}
    require(len(updates)==len(edits) and all(digest(new) and (old is None or digest(old)) for old,new in updates.values()),
            'invalid original posting updates')
    born = sorted(k for k,(old,new) in updates.items() if old is None)
    require(len(predecessors)==len(born),'incomplete old birth gaps')
    missing = defaultdict(list)
    for pred,k in zip(predecessors,born,strict=True):
        missing[pred].append(k)
    meta = {}
    for k,slot,g,after,head in descriptors:
        require(k not in meta and uint(slot) and slot<state.count and uint(g) and g<state.groups.count
                and digest(head) and (after is None or k<after),'inconsistent prior slot metadata')
        meta[k] = slot,g,after,head
    exist = {k for k,(old,_) in updates.items() if old is not None}
    require(set(meta)==exist|(set(missing)-{None}) and all(meta[k][3]==updates[k][0] for k in exist),
            'old key metadata does not match the complete source batch')
    afters = {}
    first = state.minimum
    for pred,names in missing.items():
        high = first if pred is None else meta[pred][2]
        require((pred is None or pred<names[0]) and (high is None or names[-1]<high),
                'a requested birth is outside an authenticated gap')
        if pred is None:
            first = names[0]
        else:
            afters[pred] = names[0]
        afters.update(zip(names, [*names[1:],high],strict=True))

    top = state.groups
    patches,groups = [],[]
    for k in sorted(set(missing)-{None}):
        slot,g,previous,head = meta[k]
        patches.append((slot,session.bound(k,previous,head),session.bound(k,afters[k],head)))
        groups.append(g)
    if patches:
        top = fixed_members(session,top,patches,groups)

    fresh = {k:state.count+i for i,k in enumerate(born)}
    converted,hints = [],[]
    for k,(prior,new) in updates.items():
        if prior is None:
            converted.append((fresh[k],None,session.bound(k,afters[k],new)))
            hints.append(None)
        else:
            slot,g,previous,_ = meta[k]
            neighbor = afters.get(k,previous)
            converted.append((slot,session.bound(k,neighbor,prior),session.bound(k,neighbor,new)))
            hints.append(g)
    if split:
        top,moves,_,_ = refine_partition(session,top,converted,hints,batch_lookup=True)
    else:
        old_rows = [(v,g) for v,g in zip(converted,hints) if g is not None]
        if old_rows:
            top = fixed_members(session,top,[v for v,g in old_rows],[g for v,g in old_rows])
        moves = []
        if born:
            additions = sorted((slot,head) for slot,old,head in converted if old is None)
            group = top.count
            top = session.update(top,[(group,None,session.build(additions).wire())])
            moves = [(slot,None,group.to_bytes(8,'big')) for slot,head in additions]
    return State(state.count+len(born),first,top),moves,afters


def lookup(session,state,key,proof):
    route(key)
    if proof is None:
        require(state.minimum is None or key<state.minimum,'no licensed gap below the minimum')
        return None
    k,slot,g,after,head = proof
    require(uint(slot) and slot<state.count and uint(g) and g<state.groups.count and
            (k==key or (k<key and (after is None or key<after))),'wrong target or predecessor')
    group = session.find(state.groups,g)
    require(group is not None and session.find(Ref.read(group),slot)==session.bound(k,after,head),
            'untrusted short ID or incorrect typed posting row')
    return head if k==key else None


class Archive:
    def __init__(self,*,memo=False):
        self.store = {}
        self.states = [State(0,None,EMPTY)]
        self.ids = {}
        self.locator = Locator({},0)
        self.meta = {}
        self.log = defaultdict(list)
        self.node_cache = {} if memo else None
        self.row_cache = {} if memo else None
        self.catalogue = sqlite3.connect(':memory:')
        self.catalogue.execute('create table names(key blob primary key) without rowid')

    def predecessor(self,key):
        found = self.catalogue.execute('select key from names where key < ? order by key desc limit 1',(route(key),)).fetchone()
        return int.from_bytes(found[0],'big') if found else None

    def append(self,edits,split):
        state = self.states[-1]
        epoch = len(self.states)
        born = sorted(k for k,old,_ in edits if old is None)
        predecessors = [self.predecessor(k) for k in born]
        known = sorted({k for k,old,_ in edits if old is not None}|(set(predecessors)-{None}))
        descriptors = [[k,self.ids[k],self.locator.current[self.ids[k]],*self.meta[k]] for k in known]
        s = SmallSession(store=self.store,node_cache=self.node_cache,row_cache=self.row_cache)
        new,moves,afters = update(s,state,edits,split,descriptors,predecessors)
        verifier = SmallSession(proof=s.emitted)
        checked = update(verifier,state,edits,split,descriptors,predecessors)
        verifier.finish()
        require(checked==(new,moves,afters),'different adjacency-based publication')
        self.catalogue.executemany('insert into names values(?)',[(route(k),) for k in born])
        self.ids.update((k,state.count+i) for i,k in enumerate(born))
        self.locator.update(epoch,moves)
        heads = {k:head for k,_,head in edits}
        for k in set(afters)|heads.keys():
            next_key,head = self.meta.get(k,(None,None))
            self.meta[k] = afters.get(k,next_key),heads.get(k,head)
            self.log[k].append((epoch,*self.meta[k]))
        self.states.append(new)
        return [split,descriptors,predecessors,s.emitted],dict(created=s.creations,opened=len(s.emitted),
            structural_blocks=s.blocks,uncached_structure=s.all_blocks,row_calls=s.row_calls,
            row_hashes=s.row_hashes,predecessors=len(set(predecessors)-{None}))

    def close(self):
        self.catalogue.close()

    def at(self,key,epoch,*,predecessor=None):
        require(0<=epoch<len(self.states),'unknown stored historical header')
        s = self.states[epoch]
        if s.minimum is None or key<s.minimum:
            return None
        choices = self.log.get(key,())
        i = bisect_right(choices,epoch,key=lambda v:v[0])-1
        k = key if i>=0 else predecessor
        require(k is not None and k in self.log,'unavailable provider historical gap hint')
        hist = self.log[k]
        j = bisect_right(hist,epoch,key=lambda v:v[0])-1
        require(j>=0,'predecessor not yet registered')
        _,after,head = hist[j]
        slot = self.ids[k]
        return [k,slot,self.locator.at(slot,epoch),after,head]
