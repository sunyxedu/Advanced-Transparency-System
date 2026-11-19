"""One fullest-child dispatch per full page receive; unserved packets remain independently searchable."""

from dataclasses import dataclass

import packet_directory as pd
import packet_runs as runs
import packet_splice
from packed_digit_runs import require


def widths(shape):
    return shape.pieces(shape.limit-1)+(1,)


def largest(entries, limit):
    if not entries:
        return None
    slot,cell = max(entries.items(),key=lambda item:(len(item[1].ready)*limit+item[1].queue.size,-item[0]))
    return slot if cell.ready else None


def check_load(entries, arity, limit):
    mass = sum(len(v.ready)*limit+v.queue.size for v in entries.values())
    require(mass <= arity*(limit-1) and
            all(len(v.ready) <= arity.bit_length() for v in entries.values()),"invalid frozen queue load")


@dataclass(frozen=True, slots=True)
class Merge:
    groups: tuple
    order: tuple


def release(shape, root, witness):
    spans = widths(shape)
    require(type(witness) is Merge and type(witness.groups) is tuple and
            len(witness.groups) == len(spans),"invalid frozen packet")
    flat,stack = [],runs.NIL
    for n,part in zip(spans,witness.groups,strict=True):
        require(type(part) is tuple and len(part)==n,"wrong frozen run size")
        stack = runs.push(stack,n,runs.index(part).root())
        flat.extend(part)
    require(stack==root,"unbound frozen rows")
    return runs.sorted_rows(flat,witness.order)


@dataclass(frozen=True, slots=True)
class Batch:
    old: tuple
    carries: tuple
    merge: Merge | None
    child: object


def process_page(profile,level,root,packet,proof,deliver):
    shape,arity = profile.geometry,profile.arity(level)
    fragments = sorted(pd.partition(profile,level,packet).items())
    require(type(proof) is Batch and type(proof.old) is tuple and type(proof.carries) is tuple and
            len(proof.carries)==(len(fragments) if profile.splice else len(packet)),"invalid scheduled page call")
    header,_ = pd.page(proof.old,arity,shape.limit)
    require(header.root()==root,"wrong scheduled start page")
    entries = dict(proof.old)
    check_load(entries,arity,shape.limit)
    carries = iter(proof.carries)
    for slot,fragment in fragments:
        cell = entries.get(slot,pd.EMPTY_CELL)
        q,ready = cell.queue,cell.ready
        if profile.splice:
            first = min(len(fragment),shape.limit-1-q.size)
            witness = next(carries)
            if first:
                q = packet_splice.verify(shape,q,fragment[:first],witness)
            else:
                require(witness is None,"extra data before freeze")
            if first<len(fragment):
                ready += (runs.push(q.stack,1,fragment[first].leaf()),)
                q = runs.EMPTY
                if first+1<len(fragment):
                    q = packet_splice.verify(shape,q,fragment[first+1:],None)
            entries[slot] = pd.Cell(q,cell.target,ready)
            continue
        for row in fragment:
            carry = next(carries)
            if q.size+1 == shape.limit:
                require(carry is None,"unnecessary final carry")
                ready += (runs.push(q.stack,1,row.leaf()),)
                q = runs.EMPTY
            else:
                q,full = runs.append(shape,q,row,carry)
                require(full is None,"unscheduled dispatch")
        entries[slot] = pd.Cell(q,cell.target,ready)
    chosen = largest(entries,shape.limit)
    if chosen is None:
        require(proof.merge is None and proof.child is None,"unexpected scheduled child")
    else:
        old = entries[chosen]
        full = release(shape,old.ready[0],proof.merge)
        target = deliver(chosen,old.target,full,proof.child)
        entries[chosen] = pd.Cell(old.queue,target,old.ready[1:])
    check_load(entries,arity,shape.limit)
    return pd.page(sorted(entries.items()),arity,shape.limit)[0].root()


def verify_pending(profile,level,cell,key,lo,hi,latest,parts):
    require(type(parts) is tuple and len(parts)==len(cell.ready)+1 and
            len(cell.ready)<=profile.arity(level).bit_length(),"incorrect number of pending packets")
    shape = profile.geometry
    found = []
    for root,windows in zip(cell.ready,parts[:-1],strict=True):
        found.extend(runs.verify_parts(widths(shape),root,key,lo,hi,latest,windows))
    found.extend(runs.verify_query(shape,cell.queue,key,lo,hi,latest,parts[-1]))
    require(all(x.position<y.position for x,y in zip(found,found[1:])),"misordered frozen queues")
    return tuple(found[-1:] if latest else found)


class Frozen:
    def __init__(self,partial,row):
        self.partial = partial
        self.last = runs.Run((row,))
        self.root = runs.push(partial.state.stack,1,self.last.tree.root())

    def open(self,key,lo,hi,latest):
        return self.partial.open(key,lo,hi,latest)+(self.last.open(key,lo,hi,latest),)

    def merge(self):
        groups = tuple(run.rows for run in self.partial.runs)+(self.last.rows,)
        flat = [v for group in groups for v in group]
        order = tuple(sorted(range(len(flat)),key=lambda i:flat[i].order))
        return Merge(groups,order),runs.sorted_rows(flat,order)


class Page(pd.Page):
    def __init__(self):
        super().__init__()
        self.ready = {}

    def snapshot(self):
        return tuple((s,pd.Cell(self.queues[s].state,self.targets.get(s,pd.NO_TARGET),
                                tuple(f.root for f in self.ready.get(s,())))) for s in sorted(self.queues))

    def receive(self,profile,level,packet,deliver):
        shape = profile.geometry
        old = self.snapshot()
        carries = []
        for slot,fragment in sorted(pd.partition(profile,level,packet).items()):
            if slot not in self.queues:
                self.queues[slot] = runs.Archive(shape)
            if profile.splice:
                partial = self.queues[slot]
                first = min(len(fragment),shape.limit-1-partial.state.size)
                carries.append(packet_splice.add(partial,fragment[:first]) if first else None)
                if first<len(fragment):
                    self.ready.setdefault(slot,[]).append(Frozen(partial,fragment[first]))
                    partial = self.queues[slot] = runs.Archive(shape)
                    if first+1<len(fragment):
                        packet_splice.add(partial,fragment[first+1:])
                continue
            for row in fragment:
                partial = self.queues[slot]
                if partial.state.size+1 == shape.limit:
                    self.ready.setdefault(slot,[]).append(Frozen(partial,row))
                    self.queues[slot] = runs.Archive(shape)
                    carries.append(None)
                else:
                    carry,full = partial.add(row)
                    require(full is None,"native early dispatch")
                    carries.append(carry)
        chosen = largest(dict(self.snapshot()),shape.limit)
        merge = child = None
        if chosen is not None:
            frozen = self.ready[chosen].pop(0)
            merge,rows = frozen.merge()
            self.targets[chosen],child = deliver(chosen,rows)
        entries = self.snapshot()
        check_load(dict(entries),profile.arity(level),shape.limit)
        self.header,self.tree = pd.page(entries,profile.arity(level),shape.limit)
        return self.header.root(),Batch(old,tuple(carries),merge,child)

    def opening(self,slot,key,lo,hi,latest):
        from bitmap_merkle import prove
        target = self.targets.get(slot,pd.NO_TARGET)
        if slot not in self.queues:
            return pd.Level(self.header,None,(),((),)),target
        partial = self.queues[slot]
        frozen = self.ready.get(slot,())
        cell = pd.Cell(partial.state,target,tuple(p.root for p in frozen))
        windows = tuple(p.open(key,lo,hi,latest) for p in frozen)+(partial.open(key,lo,hi,latest),)
        return pd.Level(self.header,cell,prove(self.tree,1<<slot).siblings,windows),target
