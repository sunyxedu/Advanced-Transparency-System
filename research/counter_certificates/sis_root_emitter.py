"""Recompute original/count/slot/event checkpoints from live raw state and SIS message columns only."""

from struct import pack

import checkpoint_manifest as manifest
import counted_occurrence_log as occurrences
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from delayed_run_schedule import Span, promotion
import external_prefix_caps as caps
from immutable_run_forest import Pin
import nested_terminal as terminal
from packed_digit_runs import require
from rank_page_cover import Directory
import versioned_slot_log as log
from word_trie_locator import WordTrie


class Columns:
    def __init__(self, backend):
        self.q, self.n = backend.parameters.q,backend.parameters.dimension
        self.width = (self.q.bit_length()+7)//8
        self.zero = (0,)*self.n
        self.u = {b: tuple(t.u) for b,t in backend.bases.items()}
        self.public_bytes = sum(a.size*self.width for rows in self.u.values() for a in rows)

    def apply(self, size, position, value):
        matrix = self.u[size][position]
        return tuple(int(x) % self.q for x in matrix @ value)

    def add(self,left,right):
        return tuple((a+b) % self.q for a,b in zip(left,right,strict=True))

    def wire(self,c):
        return b"".join(v.to_bytes(self.width,"big") for v in c)


class Roots:
    def __init__(self, profile, columns):
        self.context, self.sizes, self.degrees = profile.context,profile.sizes,profile.arities
        self.clocks, self.horizon = profile.clocks,profile.horizon
        self.end = caps.hashed(b"IR-end01",self.context)
        self.col = columns
        self.live = [{} for _ in self.degrees]
        self.headers = [columns.zero for _ in self.degrees]
        self.tails = {}
        self.count = self.column_applications = self.joins = 0
        self.pin = Pin(0,caps.hashed(b"IR-root1",self.context,pack(">Q",0),self.end))

    def run_hash(self,rank,base,span,c):
        return caps.hashed(b"PR-run01",self.context,pack(">BQB",rank,base+span.start,span.height),self.col.wire(c))

    def append(self, message):
        require(type(message) is bytes and len(message)==32 and self.count < self.horizon,"invalid raw projector input")
        total, carry = self.count,message
        heads = []
        col = self.col
        for level,clock in enumerate(self.clocks):
            r = level+1
            parents, count = divmod(total,clock.b)
            base,live = total-count,self.live[level]
            header = self.headers[level]
            single = Span(count,0)
            item = col.apply(clock.b,count,list(carry))
            add = [(single,item)]
            merge = promotion(count+1,clock.b)
            edits = {}
            if merge:
                old = []
                for part in merge.halves():
                    group, old_part, previous = live.pop(part.slot)
                    require(group == base and old_part == part,"incorrect live run being promoted")
                    edits[part.slot] = [-v for v in self.run_hash(r,base,part,previous)]
                    old.append(previous)
                add.append((merge,col.add(*old)))
                self.joins += 1
            for part,c in add:
                occupied = live.get(part.slot)
                require(occupied is None or occupied[0] != base,"occupied current header position")
                live[part.slot] = base,part,c
                edits[part.slot] = list(self.run_hash(r,base,part,c))
            self.column_applications += 1 + len(edits)
            for slot,delta in edits.items():
                header = col.add(header,col.apply(clock.header_size,slot,delta))
            name = caps.hashed(b"PR-head1",self.context,pack(">BQQ",r,base,count+1),col.wire(header))
            total = parents
            if count+1 == clock.b:
                heads.append(caps.hashed(b"IR-null1",self.context,bytes([r])))
                # Group tags invalidate the whole cover without clearing a large table at this tick.
                self.headers[level] = col.zero
                carry = name
            else:
                self.headers[level] = header
                heads.append(name)
                break
        tail = self.tails.get(len(heads)+1,self.end)
        for r in range(len(heads),0,-1):
            tail = caps.hashed(b"IR-link1",self.context,bytes([r]),heads[r-1],tail)
            self.tails[r] = tail
        self.count += 1
        self.pin = Pin(self.count,caps.hashed(b"IR-root1",self.context,pack(">Q",self.count),tail))
        return self.pin


class CurrentPages:
    def __init__(self,p,col):
        self.store = Roots(p.forest,col)
        self.context = p.forest.context
        self.bits,self.depth,self.degree,self.width,self.zero = p.bits,p.depth,p.degree,p.cell_bytes,p.zero
        self.live = {}
        self.updates = 0

    def append(self,slot):
        path = []
        previous = self.store.count
        for rank in range(self.depth,0,-1):
            key = rank,slot >> (self.bits*rank)
            entry = self.live.get(key)
            require((entry[0] if entry else 0) == previous,"incorrect live page pointer")
            body = entry[1] if entry else self.zero
            offset = ((slot >> (self.bits*(rank-1))) % self.degree)*self.width
            previous = int.from_bytes(body[offset:offset+self.width],"big")
            path.append((key,body,offset))
        value = previous+1
        for key,body,offset in reversed(path):
            rank = key[0]
            page = body[:offset]+value.to_bytes(self.width,"big")+body[offset+self.width:]
            pin = self.store.append(caps.hashed(b"PP-leaf1",self.context,bytes([rank]),page))
            value = pin.count
            self.live[key] = value,page
        self.updates += 1
        return log.slots.Pin(self.updates,self.store.pin.root)


class RawEmitter:
    def __init__(self,p):
        base = p.base
        self.columns = Columns(p.forest.backend)
        self.row_context,self.context = base.ctx,p.context
        self.policy,self.limit = base.policy,base.directory.limit
        self.rows,self.events = Roots(base.forest,self.columns),Roots(p.forest,self.columns)
        self.pages = CurrentPages(base.pages,self.columns)
        self.raw = Directory(TreeHash,False)
        self.map = WordTrie(256,173,64)
        self.live = {0:log.Row(0,1,None,None,None)}
        self.histories,self.chain = {},{}
        first = self.rows.append(TreeHash.leaf(b"SVROW001"+self.row_context+self.live[0].wire()))
        index = self.pages.append(0)
        cp = log.Cut(0,TreeHash.empty,1,1,first.root,index,base.initial_vm)
        self.cut = occurrences.Cut(cp,self.events.pin)

    def append(self,frame,raw,labels):
        old = self.cut.directory
        src,heads = manifest.make(self.policy,old.size,raw,labels,tree_catalogue=True)
        require(frame.before == old.continuation and frame.journal == src.statement(),"different certified source projection")
        known = {}
        for key,_ in heads:
            found = self.map.locate(key)
            target = found.found or found.pred
            slot = target.value if target is not None else 0
            known[slot] = self.live[slot]
        by_key = dict(heads)

        def extend(key,slot,previous,ref):
            require(ref == by_key[key].ref,"source ref mismatch")
            if previous is None:
                found = self.map.locate(key)
                require(found.found is None and slot == len(self.histories)+1,"different fresh slot")
                self.map.insert(key,slot,found)
                self.histories[slot] = terminal.Archive()
            history = self.histories[slot]
            require((history.top.item if history.top else None)==previous,"incorrect current posting state")
            history.add(by_key[key])
            return history.top.item

        used,emit = log.derive(old,src.rows,known,extend)
        require(used <= self.limit,"current slot capacity exceeded")
        index = old.index
        for row in emit:
            self.live[row.slot] = row
            self.rows.append(TreeHash.leaf(b"SVROW001"+self.row_context+row.wire()))
            index = self.pages.append(row.slot)
        inputs = {}
        for j,(body,names) in enumerate(zip(raw,labels,strict=True)):
            leaf = TreeHash.leaf(body)
            self.raw.append_leaf(leaf)
            for key in {route(name) for name in names}:
                inputs.setdefault(key,[]).append((old.size+j,leaf))
        for key,ref,slot,count in occurrences.source_groups(src,emit):
            number,chain = self.chain.get(slot,(0,caps.hashed(b"CE-first",self.context,pack(">Q",slot))))
            require(number == count and len(inputs[key]) == ref.count,"incorrect live occurrence state")
            for pos,leaf in inputs[key]:
                number += 1
                chain = caps.hashed(b"CE-chain",self.context,pack(">QQQ",slot,number,pos),leaf,chain)
                body = occurrences.Event(slot,number,pos,leaf,chain).wire()
                self.events.append(caps.hashed(b"CE-row01",self.context,body))
            self.chain[slot] = number,chain
        result = log.Cut(old.size+len(raw),self.raw.root(),used,self.rows.count,self.rows.pin.root,index,frame.after)
        self.cut = occurrences.Cut(result,self.events.pin)
        return self.cut
