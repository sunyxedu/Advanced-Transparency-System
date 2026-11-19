"""One fullest-child dispatch per full page receive; unserved packets remain independently searchable."""

from dataclasses import dataclass, replace

import packet_directory as pd
import packet_runs as runs
import packet_splice
import packet_filters
import packet_fragments as chains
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


@dataclass(frozen=True, slots=True)
class Direct:
    groups: tuple
    order: tuple


def together(older,new):
    if not older:
        return new
    if older[-1].order < new[0].order:
        return tuple(older)+tuple(new)
    if new[-1].order < older[0].order:
        return tuple(new)+tuple(older)
    merged = []
    a = b = 0
    while a<len(older) and b<len(new):
        if older[a].order < new[b].order:
            merged.append(older[a])
            a+=1
        else:
            require(new[b].order < older[a].order,"duplicate in direct packet")
            merged.append(new[b])
            b+=1
    return tuple(merged)+tuple(older[a:])+tuple(new[b:])


def direct_input(shape,queue,portion,witness):
    require(type(witness) is Direct and type(witness.groups) is tuple
            and type(witness.order) is tuple and queue.size+len(portion)==shape.limit,
            "invalid direct frozen input")
    spans = shape.pieces(queue.size)
    require(len(spans)==len(witness.groups),"missing direct predecessor runs")
    stack,flat = runs.NIL,[]
    for n,part in zip(spans,witness.groups,strict=True):
        require(type(part) is tuple and len(part)==n,"wrong direct predecessor size")
        stack = runs.push(stack,n,runs.index(part).root())
        flat.extend(part)
    require(stack==queue.stack,"wrong direct predecessor root")
    if len(spans)<=1:
        require(not witness.order,"unnecessary old permutation")
        older = flat
    else:
        older = runs.sorted_rows(flat,witness.order)
    return together(older,portion)


def planned(entries,fragments,limit):
    masses={s:c.queue.size+len(c.ready)*limit for s,c in entries.items()}
    for s,rows in fragments:
        masses[s]=masses.get(s,0)+len(rows)
    choice=max(masses,key=lambda s:(masses[s],-s))
    return choice if masses[choice]>=limit else None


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
    selected = planned(entries,fragments,shape.limit) if profile.fuse else None
    entries = apply_cells(profile,entries,fragments,proof,selected,deliver)
    check_load(entries,arity,shape.limit)
    return pd.page(sorted(entries.items()),arity,shape.limit)[0].root()


def apply_cells(profile,entries,fragments,proof,selected,deliver):
    shape=profile.geometry
    carries = iter(proof.carries)
    masks = None
    if profile.filters is not None:
        for c in entries.values():
            packet_filters.check(c)
        masks = packet_filters.updated(profile.filters,shape.limit,entries,fragments,selected)
    direct = None
    for slot,fragment in fragments:
        cell = entries.get(slot,pd.EMPTY_CELL)
        q,ready = cell.queue,cell.ready
        if profile.chain:
            require(next(carries) is None,"unexpected fragment carry")
            take=shape.limit-q.size
            if len(fragment)<take:
                q=chains.extend(q,fragment)
            else:
                part=fragment if len(fragment)==take else fragment[:take]
                if selected==slot and not ready:
                    direct=together(chains.release(q.size,q.stack,proof.merge),part)
                else:
                    full=chains.extend(q,part)
                    ready=(*ready,full.stack)
                q=chains.extend(runs.EMPTY,fragment[take:])
            entries[slot]=pd.Cell(q,cell.target,ready)
            continue
        if profile.splice:
            first = min(len(fragment),shape.limit-1-q.size)
            witness = next(carries)
            if selected==slot and not ready:
                require(witness is None,"unnecessary immediate carry")
                take=shape.limit-q.size
                require(0<take<=len(fragment),"invalid direct dispatch size")
                portion=fragment if take==len(fragment) else fragment[:take]
                direct=direct_input(shape,q,portion,proof.merge)
                q=runs.EMPTY
                if take<len(fragment):
                    q=packet_splice.verify(shape,q,fragment[take:],None)
                entries[slot]=pd.Cell(q,cell.target)
                continue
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
    chosen = selected if profile.fuse else largest(entries,shape.limit)
    if direct is not None:
        old=entries[chosen]
        entries[chosen]=pd.Cell(old.queue,deliver(chosen,old.target,direct,proof.child))
    elif chosen is None:
        require(proof.merge is None and proof.child is None,"unexpected scheduled child")
    else:
        old = entries[chosen]
        full = chains.release(shape.limit,old.ready[0],proof.merge) if profile.chain else release(shape,old.ready[0],proof.merge)
        target = deliver(chosen,old.target,full,proof.child)
        entries[chosen] = pd.Cell(old.queue,target,old.ready[1:])
    if masks is not None:
        entries={s:replace(c,filters=masks[s]) for s,c in entries.items()}
    return entries


def verify_pending(profile,level,cell,key,lo,hi,latest,parts,filter_bit=None):
    bound=(2*profile.arity(level).bit_length()+1) if profile.priority else profile.arity(level).bit_length()
    require(type(parts) is tuple and len(parts)==len(cell.ready)+1 and
            len(cell.ready)<=bound,"incorrect number of pending packets")
    shape = profile.geometry
    found = []
    bit = None
    if profile.filters is not None:
        packet_filters.check(cell)
        bit = filter_bit if filter_bit is not None else profile.filters.bit(key)
    for i,(root,windows) in enumerate(zip(cell.ready,parts[:-1],strict=True)):
        if bit is not None and not (bit & cell.filters[i]):
            require(windows is None,"unnecessary certified-negative frozen packet")
            continue
        if profile.chain:
            found.extend(chains.lookup(shape.limit,root,key,lo,hi,latest,windows))
        else:
            found.extend(runs.verify_parts(widths(shape),root,key,lo,hi,latest,windows))
    if bit is not None and not (bit & cell.filters[-1]):
        require(parts[-1] is None,"unnecessary certified-negative queue")
    else:
        if profile.chain:
            found.extend(chains.lookup(cell.queue.size,cell.queue.stack,key,lo,hi,latest,parts[-1]))
        else:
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
    def __init__(self,filter_spec=None):
        super().__init__()
        self.ready = {}
        self.filter_spec = filter_spec
        self.masks = {}

    def snapshot(self):
        return tuple((s,self.cell(s)) for s in sorted(self.queues))

    def cell(self,s):
        return pd.Cell(self.queues[s].state,self.targets.get(s,pd.NO_TARGET),
                       tuple(f.root for f in self.ready.get(s,())),
                       self.masks.get(s,(0,)) if self.filter_spec else ())

    def receive(self,profile,level,packet,deliver):
        shape = profile.geometry
        carries = []
        fragments=sorted(pd.partition(profile,level,packet).items())
        if profile.priority:
            import packet_priority
            arity=profile.arity(level)
            cut=packet_priority.native_cut(self,fragments,arity,shape.limit)
            old,selected=cut.entries,cut.chosen
        else:
            old = self.snapshot()
            selected=planned(dict(old),fragments,shape.limit) if profile.fuse else None
        masks=packet_filters.updated(self.filter_spec,shape.limit,dict(old),fragments,selected) if self.filter_spec else None
        direct = merge = None
        for slot,fragment in fragments:
            if slot not in self.queues:
                self.queues[slot] = chains.Archive() if profile.chain else runs.Archive(shape)
            if profile.chain:
                q=self.queues[slot]
                take=shape.limit-q.state.size
                if len(fragment)<take:
                    q.append(fragment)
                else:
                    part=fragment if len(fragment)==take else fragment[:take]
                    if selected==slot and not self.ready.get(slot):
                        merge,prior=q.merge()
                        direct=together(prior,part)
                    else:
                        q.append(part)
                        self.ready.setdefault(slot,[]).append(q)
                    q=self.queues[slot]=chains.Archive()
                    q.append(fragment[take:])
                carries.append(None)
                continue
            if profile.splice:
                partial = self.queues[slot]
                if selected==slot and not self.ready.get(slot):
                    take=shape.limit-partial.state.size
                    groups=tuple(node.rows for node in partial.runs)
                    old_rows=[v for part in groups for v in part]
                    order=tuple(sorted(range(len(old_rows)),key=lambda i:old_rows[i].order)) if len(groups)>1 else ()
                    merge=Direct(groups,order)
                    portion=fragment if take==len(fragment) else fragment[:take]
                    direct=together(runs.sorted_rows(old_rows,order) if order else old_rows,portion)
                    self.queues[slot]=runs.Archive(shape)
                    if take<len(fragment):
                        packet_splice.add(self.queues[slot],fragment[take:])
                    carries.append(None)
                    continue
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
        chosen = selected if profile.fuse else largest(dict(self.snapshot()),shape.limit)
        child = None
        if direct is not None:
            self.targets[chosen],child=deliver(chosen,direct)
        elif chosen is not None:
            frozen = self.ready[chosen].pop(0)
            merge,rows = frozen.merge()
            self.targets[chosen],child = deliver(chosen,rows)
        if masks is not None:
            self.masks.update(masks)
        if profile.priority:
            return packet_priority.install(self,cut,fragments,tuple(carries),merge,child)
        entries = self.snapshot()
        check_load(dict(entries),profile.arity(level),shape.limit)
        self.header,self.tree = pd.page(entries,profile.arity(level),shape.limit)
        return self.header.root(),Batch(old,tuple(carries),merge,child)

    def opening(self,slot,key,lo,hi,latest,filter_bit=None):
        from bitmap_merkle import prove
        target = self.targets.get(slot,pd.NO_TARGET)
        if slot not in self.queues:
            return pd.Level(self.header,None,(),() if self.filter_spec else ((),)),target
        partial = self.queues[slot]
        frozen = self.ready.get(slot,())
        filters=self.masks[slot] if self.filter_spec else ()
        cell = pd.Cell(partial.state,target,tuple(p.root for p in frozen),filters)
        components=(*frozen,partial)
        bit=(filter_bit if filter_bit is not None else self.filter_spec.bit(key)) if self.filter_spec else None
        windows=tuple(v.open(key,lo,hi,latest) if bit is None or (bit & filters[i]) else None
                      for i,v in enumerate(components))
        return pd.Level(self.header,cell,prove(self.tree,1<<slot).siblings,windows),target
