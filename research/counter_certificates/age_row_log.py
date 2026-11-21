"""Source-checked time windows with a recent-first authenticated forest of single-spend resources."""

from bisect import bisect_left, bisect_right
from dataclasses import replace
from struct import pack

import age_hash_forest as forest
import birth_predecessors as keys
from causal_graph_cells import Cut, Resource
from causal_graph_receipt import profile_wire, source_segment
from causal_graph_source import Stamp, consume, inputs
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
import external_prefix_caps as caps
from graph_issuances import State
from monotone_graph import Reader, field
import one_boundary_window as one
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion
from single_row_history import replacements
from vindex_history import digest, uint


def initial_rows(p):
    store = forest.Archive(forest.Suite(p.scope))
    store.batch([], [p.layout.leaf(Resource(p.sentinel,0).wire())])
    return store


def initial(p):
    return State(0, initial_rows(p).root, p.genesis, TreeHash.empty)


def record(p, index, root, cut):
    return TreeHash.leaf(b'ARissue1'+p.scope+pack('>Q',index)+root+cut.wire())


def replay(p, old, stamp, events, consumed, external):
    require(len(events) == len(consumed) and stamp.events == old.events+len(events)
            and stamp.size > old.size and stamp.events < p.stride, 'different original occurrence interval')
    changed, spent, fresh = [], {}, []
    for i, old_id in enumerate(consumed):
        event = old.events+i+1
        key, pos, leaf = events[i]
        require(uint(old_id) and old_id < old.rows+len(fresh) and old.size <= pos < stamp.size,
                'unknown or future original input row')
        if old_id < old.rows:
            require(old_id in external and old_id not in spent, 'unknown or already consumed old row')
            item = external[old_id]
        else:
            item = fresh[old_id-old.rows]
        require(item.row.ordinal == old_id and not item.spender and item.creator < event,
                'row cannot be spent a second time')
        new = replacements(p,item.row,key,pos,leaf,old.rows+len(fresh),stamp.size)
        retired = replace(item,spender=event,death=stamp.size)
        if old_id < old.rows:
            require(item.row.born <= old.size, 'unallocated external row')
            spent[old_id] = retired
            changed.append((old_id,p.layout.leaf(item.wire()),p.layout.leaf(retired.wire())))
        else:
            fresh[old_id-old.rows] = retired
        fresh.extend(Resource(row,event) for row in new)
    require(len(spent) == len(external) and old.rows+len(fresh) <= p.stride, 'unused external row or exceeded extent')
    cut = Cut(stamp.size,stamp.events,old.rows+len(fresh),stamp.raw,stamp.continuation,stamp.journal,stamp.tape)
    return cut,changed,spent,fresh


class Archive:
    def __init__(self, p, tree, raw):
        self.p, self.tree, self.raw = p, tree, raw
        self.store = initial_rows(p)
        self.catalogue = Directory(TreeHash,True)
        self.states = [initial(p)]
        self.rows = [Resource(p.sentinel,0)]
        self.names, self.live = None, {None:0}
        self.birth, self.versions = {}, {None:[(0,0)]}
        self.positions, self.ordinals = {}, {}
        self.frames, self.witnesses = [], []
        self.pending_start = 0

    def append(self, frame, labels):
        p, state = self.p, self.states[-1]
        old = state.cut
        data = self.raw[old.size:old.size+len(labels)]
        previous = Stamp.from_cut(state.index,old)
        src = inputs(p,previous,frame,self.tree,data,labels)
        stamp, events = consume(p,previous,frame,src)
        require(self.tree.at(stamp.size).root == stamp.raw, 'different original RFC source')
        heads, seen, ids, external, new_keys = {}, [], [], {}, []
        key_tree, ordinal = self.names, old.rows
        for key, pos, _ in events:
            same = key in heads or key in self.live
            prior = key if same else keys.at(key_tree,key,stamp.size)
            old_id = heads[prior] if prior in heads else self.live[prior]
            ids.append(old_id)
            if old_id < old.rows:
                external[old_id] = self.rows[old_id]
            if not same:
                heads[prior] = ordinal
                ordinal += 1
                new_keys.append(key)
                key_tree = keys.insert(key_tree,key,stamp.size)
            heads[key] = ordinal
            seen.append((key,pos,ordinal))
            ordinal += 1
        end, changes, spent, fresh = replay(p,old,stamp,events,ids,external)
        additions = [p.layout.leaf(v.wire()) for v in fresh]
        proof = self.store.batch(changes,additions)
        require(ordinal == self.store.count == end.rows and
                self.store.suite.verify_batch(state.root,old.rows,changes,additions,proof) == self.store.root,
                'different honest patched row forest')
        for i,v in spent.items():
            self.rows[i] = v
        self.rows.extend(fresh)
        self.names = key_tree
        self.live.update(heads)
        for k in new_keys:
            self.birth[k] = end.size
        for k,idx in heads.items():
            self.versions.setdefault(k,[]).append((end.size,idx))
        for k,pos,idx in seen:
            self.ordinals.setdefault(k,[]).append(idx)
            self.positions.setdefault(k,[]).append(pos)
        self.catalogue.append_leaf(record(p,stamp.index,self.store.root,end))
        self.states.append(State(stamp.index,self.store.root,end,self.catalogue.root()))
        self.frames.append((frame.journal,src,end))
        self.witnesses.append((ids,external,proof))
        return self.states[-1]

    def job(self, trust, first=None, last=None):
        p = self.p
        first = self.pending_start if first is None else first
        stop = self.states[-1].index if last is None else last
        require(self.pending_start <= first < stop <= self.states[-1].index,'unknown age-forest source interval')
        a,b = self.states[first],self.states[stop]
        peaks = []
        offset = 0
        prefix = self.catalogue.at(first)
        for bit in reversed(range(first.bit_length())):
            if first >> bit & 1:
                peaks.append(prefix.subroot(offset,1<<bit))
                offset += 1<<bit
        mode = trust.parts[2]
        interval = slice(first-self.pending_start,stop-self.pending_start)
        raw, _ = source_segment(p, trust.origin.encode(), trust.raw_image, mode, first,a.cut,self.frames[interval])
        pieces = [b'ARinput1',bytes([mode]),profile_wire(p,trust.origin.encode(),trust.raw_image),pack('>Q',first),
                  a.root,a.cut.wire(),*peaks,field(raw)]
        for ids,external,proof in self.witnesses[interval]:
            pieces.append(pack('>I',len(external)))
            for j in sorted(external):
                pieces.append(field(external[j].wire()))
            pieces.extend(pack('>Q',i) for i in ids)
            pieces.extend((pack('>I',len(proof)),proof))
        return b''.join(pieces), b'ARclaim1'+bytes([mode,p.bits])+p.scope+trust.raw_image+a.wire()+b.wire()

    def release_through(self, index):
        require(self.pending_start <= index <= self.states[-1].index, 'unknown certified age-forest prefix')
        used = index-self.pending_start
        del self.frames[:used]
        del self.witnesses[:used]
        self.pending_start = index

    def issued(self, index):
        state = self.states[index]
        path = inclusion_path(self.catalogue.at(self.catalogue.count),index-1) if index else ()
        return [index, state.root, state.cut.wire(), path]

    def query(self, index, size, name, low, high, latest):
        cut = self.states[index].cut
        key = route(name)
        known = key in self.birth and self.birth[key] <= cut.size
        k = key if known else keys.at(self.names,key,cut.size)
        versions = self.versions[k]
        live_id = self.live[k] if index == self.states[-1].index else versions[bisect_right(versions,(cut.size,1<<64))-1][1]
        live = self.rows[live_id].row
        positions, ordinals = self.positions.get(key,()), self.ordinals.get(key,())
        left = right = 0
        if known:
            left = None if latest else bisect_left(positions,low,0,live.count)
            right = live.count if high == cut.size else bisect_left(positions,high,0,live.count)
        i, mode, hint, values = one.make(key,low,high,latest,live,left,right,ordinals,positions,
                                         self.raw,lambda j:self.rows[j].row)
        item = self.rows[i]
        tag, path = self.store.open(i)
        require(tag == self.p.layout.leaf(item.wire()), 'different stored current row')
        return caps.encode([consistency_path(self.tree.at(cut.size),size),i,mode,hint,values,item.wire(),path])


def verify_source(trust, image, receipts, host, signed, sumdb=None):
    p, mode = trust.rules(), trust.parts[2]
    current = initial(p)
    require(receipts,'missing age-forest source cover')
    for receipt in receipts:
        r = Reader(verified_journal(host,image,receipt))
        require(r.take(8) == b'ARclaim1' and r.number(1) == mode and r.number(1) == p.bits and r.take(32) == p.scope
                and r.take(32) == trust.raw_image, 'different age-forest origin, proof or policy')
        a,b = State.parse(r),State.parse(r)
        r.done()
        require(a == current and a.index < b.index < p.stride, 'nonconsecutive age-forest source interval')
        current = b
    n, root = signed_link(trust.origin,signed,current.cut,sumdb)
    return p,current,n,root


def at(source, index, root, body, path):
    p,last,_,_ = source
    require(uint(index) and index <= last.index and digest(root), 'unknown age-forest issuance')
    cut = Cut.parse(body)
    if index:
        verify_inclusion(last.index,index-1,record(p,index,root,cut),last.history,tuple(path))
    else:
        g = initial(p)
        require(root == g.root and cut == g.cut and not path,'different age-forest genesis')
    return State(index,root,cut,b'')


def old_row(source, view, i, body, proof):
    p,current,_,_ = source
    require(uint(i) and i < p.stride, 'ordinal outside public age-forest capacity')
    if i >= view.cut.rows:
        require(body is None and proof is None, 'unused evidence for a future ordinal')
        return None
    item = Resource.parse(body)
    require(i == item.row.ordinal and item.row.born <= view.cut.size and item.creator <= view.cut.events,
            'original resource outside the issued age-forest horizon')
    forest.Suite(p.scope).open(current.root,current.cut.rows,i,p.layout.leaf(body),proof)
    if item.spender > view.cut.events:
        require(item.death > view.cut.size, 'incorrect future spend time')
        return replace(item,spender=0,death=0)
    require(item.death <= view.cut.size, 'incorrect original spend time')
    return item


def read(source, view, request, packet):
    p = source[0]
    index,size,raw,key,low,high,latest,root = request
    require(index == view.index and root == view.root and uint(size) and uint(low) and uint(high)
            and low <= high <= size <= view.cut.size and type(latest) is bool,'different original age-forest query')
    link,i,mode,hint,values,body,proof = caps.decode(packet)
    verify_consistency(size,view.cut.size,raw,view.cut.raw,tuple(link))
    item = old_row(source,view,i,body,proof)
    require(item is not None, 'unallocated original age-forest boundary')
    return one.check(p,item.row,item.death or None,view.cut.size,route(key),low,high,latest,mode,hint,values)
