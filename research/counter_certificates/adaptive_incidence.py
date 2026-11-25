"""Causal hot-key promotion out of a single ordered historical master, with jointly verified posting and slot edits."""

from collections import defaultdict
from types import SimpleNamespace

import adaptive_incidence_master as master
from external_prefix_caps import encode,decode
from grouped_incidence_query import posting_check,posting_proof
from incidence_directory import Pin,Publisher as PackedPublisher,Row,Snapshot,STACK_EMPTY,classify,hashes,key_id,level,patch_banks
from incidence_merkle import hash_bytes,opaque,post_parts,posting_transition
import incidence_query as packed
from incidence_query_codec import alternatives
from packed_digit_runs import require


GENESIS = Pin(0,0,0,0,master.EMPTY_MASTER,STACK_EMPTY)


def seal(pin,ratio):
    return hash_bytes(b'IncMix01',encode([ratio,*pin.fields()]))


def epoch(pin,source,ratio,*,owner=None,wire=None):
    require(type(ratio) is int and 1 <= ratio < 1 << 32 and ((owner is None) != (wire is None)),
            'invalid verified promotion policy or role')
    groups = classify(source)
    make = owner is not None
    if not groups:
        require(make or wire == b'','unexpected zero-change witness')
        return pin,(owner.snap.birth_tree,owner.snap.top,{},[]) if make else None,b'',{}
    if make:
        actions,material = [],[]
        for name,k,values in groups:
            at = owner.where.get(k)
            if at is None:
                old = owner.resident.get(k)
                slot = None
            else:
                j,slot = at
                old = owner.physical[j][slot]
            require(old is None or old.key == k,'bad current slot address')
            if old is None:
                actions.append(None)
                material.append([])
            else:
                parts = post_parts(old.post,old.count,len(values))
                actions.append([slot,old.touches,old.count,b''.join(v.digest for v in parts)])
                material.append(parts)
    else:
        tag,actions,master_wire,bank_wire = decode(wire)
        require(tag == b'IncMixD1' and type(actions) is list and len(actions) == len(groups),'incorrect source-key population')
    total = pin.incidence+len(groups)
    births = sum(a is None for a in actions)
    population = pin.keys+births
    old_rows,incoming = defaultdict(dict),defaultdict(list)
    stay,leaving = defaultdict(dict),defaultdict(set)
    commands,versions = [],[]
    through,added = pin.through,0
    post_joins = post_pieces = promoted = 0
    for i,((name,k,values),a) in enumerate(zip(groups,actions,strict=True)):
        require(values[0][0] >= pin.through,'overlapping old source slot')
        through = max(through,values[-1][0]+1)
        if a is None:
            g = n = 0
            slot = None
            parts = []
        else:
            slot,g,n,tape = a
            require((slot is None or (type(slot) is int and slot >= 0)) and type(g) is int and type(n) is int and
                    0 < g <= pin.incidence and g <= n <= pin.occurrences,'invalid old row counts')
            parts = material[i] if make else [opaque(h) for h in hashes(tape)]
        old_post,new_post,work = posting_transition(n,values,parts)
        old = Row(k,g,n,old_post) if g else None
        new = Row(k,g+1,n+len(values),new_post)
        target = level(g+1,'frequency')
        live = slot is None and (g+1)*population <= ratio*total
        if slot is None:
            commands.append((name,old.fields() if old else None,new.fields() if live else None))
            if not live:
                require(old is not None,'first touch must register a live ordered row')
                incoming[target].append(new)
                promoted += 1
        else:
            bank = level(g,'frequency')
            require(slot not in old_rows[bank],'two source names claimed the same physical slot')
            old_rows[bank][slot] = old
            if bank == target:
                stay[bank][slot] = new
            else:
                leaving[bank].add(slot)
                incoming[target].append(new)
        if make:
            versions.append((new,live))
        added += len(values)
        post_joins += work
        post_pieces += len(parts)
    if make:
        mh,tree,master_wire,mwork = master.apply(pin.keys,pin.births,commands,old_tree=owner.snap.birth_tree)
    else:
        mh,tree,_,mwork = master.apply(pin.keys,pin.births,commands,wire=master_wire)
    require(mwork['count'] == population,'unrelated ordered key count')
    top,h,patches,bank_wire,bwork = patch_banks(pin,total,'frequency',old_rows,incoming,stay,leaving,
                    {k for _,k,_ in groups},owner=owner,evidence=None if make else bank_wire)
    out = Pin(through,pin.occurrences+added,total,population,mh,h)
    packet = encode([b'IncMixD1',actions,master_wire,bank_wire]) if make else wire
    cost = dict(groups=len(groups),births=births,occurrences=added,first_promotions=promoted,master_actions=len(commands),
                posting_hash_joins=post_joins,old_posting_pieces=post_pieces,
                master_proof_bytes=len(master_wire),bank_proof_bytes=len(encode(bank_wire)),**bwork)
    for name,v in mwork.items():
        if name != 'count':
            cost['master_'+name] = v
    return out,(tree,top,patches,versions) if make else None,packet,cost


class Publisher(PackedPublisher):
    def __init__(self,ratio=1):
        super().__init__('frequency')
        self.ratio = ratio
        self.resident = {}
        self.postings = {}
        self.snap = Snapshot(GENESIS,None,None,0)

    def append(self,source):
        source = list(source)
        pin,state,wire,work = epoch(self.snap.pin,source,self.ratio,owner=self)
        tree,top,patches,versions = state
        next_epoch = self.snap.epoch+1
        self._install(patches,source,next_epoch)
        for row,live in versions:
            self.postings[row.key,row.count] = row.post
            if live:
                self.resident[row.key] = row
            else:
                self.resident.pop(row.key,None)
        self.snap = Snapshot(pin,tree,top,next_epoch)
        return self.snap,wire,work

    def posting(self,k,n):
        return self.postings[k,n]


def serve(provider,snap,raw_size,key,lo,hi,*,latest=False):
    k = packed.question(snap.pin,raw_size,key,lo,hi,latest)
    if lo == hi:
        return [('empty',b'')],[]
    if provider.old_slot(k,snap.epoch) is not None:
        wire,ps = packed.serve(provider,snap,raw_size,key,lo,hi,latest=latest)
        return [(c,b'B'+w) for c,w in alternatives(provider,snap,key,lo,hi,latest,wire)],ps
    proof = master.prove_point(snap.birth_tree,key)
    row = master.lookup(snap.birth_tree,key)
    require(row != master.MARKER,'unresolved older promoted row')
    if row is None:
        return [('gap',b'A'+proof)],[]
    _,g,n,h = row
    root = provider.posting(k,n)
    opened,ps = posting_proof(SimpleNamespace(n=n,post=root),provider.positions[k],lo,hi,latest)
    tag,fields,*path = decode(proof)
    require(tag == b'IncMPnt1' and fields == [g,n,h],'different directed membership')
    return [('resident',b'R'+encode([g,n,opened,*path]))],ps


def read(pin,raw_size,key,lo,hi,wire,records,*,latest=False):
    packed.question(pin,raw_size,key,lo,hi,latest)
    if lo == hi:
        require(not wire and not records,'extra evidence for empty interval')
        return []
    tag,body = wire[:1],wire[1:]
    if tag == b'B':
        require(body[:4] == b'IQp1' or decode(body)[0] == b'IncRead1','wrong branch for migrated key')
        return packed.read(pin,'frequency',raw_size,key,lo,hi,body,records,latest=latest)
    if tag == b'A':
        require(not records and master.read_point(pin.keys,pin.births,key,body) is None,'wrong master absence')
        return []
    require(tag == b'R' and all(type(b) is bytes for b in records),'unknown master answer type')
    g,n,posting,*path = decode(body)
    require(type(g) is int and 0 < g <= pin.incidence and type(n) is int and g <= n <= pin.occurrences,
            'bad resident counters')
    h,ps = posting_check(n,pin.through,lo,hi,latest,posting,records)
    proof = encode([b'IncMPnt1',[g,n,h],*path])
    require(master.read_point(pin.keys,pin.births,key,proof) == [key_id(key),g,n,h],'wrong resident directory leaf')
    return list(zip(ps,records,strict=True))
