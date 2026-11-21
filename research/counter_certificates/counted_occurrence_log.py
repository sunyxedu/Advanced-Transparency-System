"""Prove old key windows with a constant number of counted occurrence anchors under original raw cuts."""

from bisect import bisect_left
from dataclasses import dataclass
from struct import pack

from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import nested_postings as posting
from packed_digit_runs import require
from rfc_catalog_query import verify_consistency
import run_row_log
from vindex_history import digest, uint
import versioned_slot_log as log


@dataclass(frozen=True, slots=True)
class Cut:
    directory: log.Cut
    events: object

    def wire(self, p):
        return caps.encode([p.context,self.directory.wire(p.base.suite),self.events.count,self.events.root])


@dataclass(frozen=True, slots=True)
class Event:
    slot: int
    rank: int
    pos: int
    leaf: bytes
    chain: bytes

    def wire(self):
        return caps.encode([self.slot,self.rank,self.pos,self.leaf,self.chain])

    @classmethod
    def decode(cls, body, cut):
        v = caps.decode(body)
        require(type(v) is list and len(v) == 5 and all(map(uint,v[:3])) and 0 < v[0] < cut.directory.used
                and 0 < v[1] <= cut.events.count and v[2] < cut.directory.size and digest(v[3]) and digest(v[4]),
                "invalid counted occurrence")
        return cls(*v)


class Profile:
    def __init__(self, base, horizon):
        self.base, self.engine = base, base.engine
        self.forest = self.engine.Profile(base.forest.backend,caps.hashed(b"CE-setup",base.suite),horizon)
        self.context = caps.hashed(b"CE-log01",base.suite,self.forest.context)

    def genesis(self):
        return Cut(self.base.genesis(),self.forest.pin(0,self.forest.end))

    def start(self, slot):
        return caps.hashed(b"CE-first",self.context,pack(">Q",slot))

    def make(self, slot, rank, pos, leaf, previous):
        chain = caps.hashed(b"CE-chain",self.context,pack(">QQQ",slot,rank,pos),leaf,previous)
        return Event(slot,rank,pos,leaf,chain)

    def leaf(self, body):
        return caps.hashed(b"CE-row01",self.context,body)

    def read_event(self, cut, slot, rank, packet):
        require(type(packet) is list and len(packet) == 3 and uint(packet[0]) and packet[0] < cut.events.count
                and type(packet[1]) is bytes and type(packet[2]) is bytes,
                "invalid immutable occurrence address")
        ordinal,body,opening = packet
        require(self.engine.read(self.forest,cut.events,ordinal,opening) == self.leaf(body), "different occurrence archive")
        record = Event.decode(body,cut)
        require(record.slot == slot and record.rank == rank,"wrong key slot or occurrence rank")
        return record


def source_groups(manifest, emissions):
    rows = {r.key:r for r in emissions}
    for key, ref in sorted(manifest.rows,key=lambda v:v[0]):
        row = rows[key]
        require(row.head is not None and row.head.ref.count >= ref.count,"invalid certified occurrence count")
        yield key,ref,row.slot,row.head.ref.count-ref.count


def verify(p, old, frame, packet):
    v = caps.decode(packet)
    require(type(v) is list and len(v)==2 and type(v[1]) is list,"invalid occurrence update")
    directory, manifest, emitted = log.verify_emissions(p.base,old.directory,frame,v[0])
    require(len(v[1]) == len(manifest.rows),"missing mapped key occurrence group")
    pin = old.events
    for (_,ref,slot,previous_count), group in zip(source_groups(manifest,emitted),v[1],strict=True):
        require(type(group) is list and len(group)==2 and type(group[1]) is list and len(group[1])==ref.count,
                "incorrect occurrence disclosures")
        anchor, items = group
        if previous_count:
            prior = p.read_event(old,slot,previous_count,anchor)
            last, chain = prior.pos,prior.chain
        else:
            require(anchor is None,"unexpected initial occurrence witness")
            last, chain = -1,p.start(slot)
        stack = []
        for i, item in enumerate(items):
            require(type(item) is list and len(item)==3 and uint(item[0]) and old.directory.size <= item[0] < directory.size
                    and item[0] > last and digest(item[1]), "incorrect original occurrence sequence")
            pos, leaf, proof = item
            posting.carry(i,stack,posting.atom(pos,leaf),posting.join)
            event = p.make(slot,previous_count+i+1,pos,leaf,chain)
            pin = p.engine.advance(p.forest,pin,p.leaf(event.wire()),proof)
            last, chain = pos,event.chain
        require(posting.fold(stack,posting.join) == ref,"occurrence vector differs from the checked original mapping")
    return Cut(directory,pin)


def anchors(left, right, count):
    return sorted({r for r in (left,right,right+1) if r is not None and 1 <= r <= count})


class Archive:
    def __init__(self, p, directory, writer, native_cuts, frames, labels, raw):
        self.p,self.directory,self.writer,self.raw = p,directory,writer,raw
        self.store = p.engine.Archive(p.forest)
        self.records, self.slots, self.positions = [],{},{}
        old = p.genesis()
        self.by_size,self.packets = {0: old},[]
        for native,frame,base_packet in zip(native_cuts[1:],frames,directory.packets,strict=True):
            expected, manifest, emitted = log.verify_emissions(p.base,old.directory,frame,base_packet)
            require(expected == directory.by_size[native.size],"different underlying directory cut")
            groups = {}
            for i in range(old.directory.size,native.size):
                for key in {route(name) for name in labels[i]}:
                    groups.setdefault(key,[]).append((i,TreeHash.leaf(raw[i])))
            require(groups.keys()=={key for key,_ in manifest.rows},"different genuine source keys")
            data = []
            for key,ref,slot,count in source_groups(manifest,emitted):
                indices = self.slots.setdefault(slot,[])
                positions = self.positions.setdefault(slot,[])
                require(len(indices) == count and len(groups[key]) == ref.count,"wrong generated occurrence counts")
                previous = self.anchor(old,slot,count) if count else None
                chain = self.records[indices[-1]].chain if count else p.start(slot)
                items = []
                for pos, leaf in groups[key]:
                    record = p.make(slot,len(indices)+1,pos,leaf,chain)
                    chain = record.chain
                    _, proof = self.store.append(p.leaf(record.wire()))
                    indices.append(len(self.records))
                    positions.append(pos)
                    self.records.append(record)
                    items.append([pos,leaf,proof])
                data.append([previous,items])
            packet = caps.encode([base_packet,data])
            new = verify(p,old,frame,packet)
            require(new == Cut(expected,self.store.cuts[-1]),"occurrence emitter disagrees with detached relation")
            self.by_size[new.directory.size] = new
            self.packets.append(packet)
            old = new

    def anchor(self, cut, slot, rank):
        i = self.slots[slot][rank-1]
        require(i < cut.events.count,"unknown occurrence at this cut")
        return [i,self.records[i].wire(),self.store.opening(cut.events.count,i)]

    def query(self, native, label, low, high, latest):
        require(uint(low) and uint(high) and low <= high <= native.size and type(latest) is bool,"incorrect window")
        cut = self.by_size[native.size]
        row,fields = self.writer.row_opening(native,label)
        identity = self.directory.row_opening(native,fields)
        if row.key != route(label):
            return caps.encode([identity,None,None,[],[]])
        c, slot = row.head.ref.count,row.slot
        positions, indices = self.positions[slot],self.slots[slot]
        left = None if latest else bisect_left(positions,low,0,c)
        right = bisect_left(positions,high,0,c)
        opened = [self.anchor(cut,slot,r) for r in anchors(left,right,c)]
        selected = ([right] if right and positions[right-1]>=low else []) if latest else range(left+1,right+1)
        values = []
        for r in selected:
            pos = self.records[indices[r-1]].pos
            values.append([pos,self.raw[pos]])
        return caps.encode([identity,left,right,opened,values])

    def archive_prefix(self, source, first, second):
        left, right = self.by_size[first],self.by_size[second]
        return caps.encode([self.p.context,self.directory.archive_prefix(source,first,second),
                            self.store.consistency(left.events.count,right.events.count)])


def query(p, cut, label, low, high, latest, packet):
    require(uint(low) and uint(high) and low <= high <= cut.directory.size and type(latest) is bool,"invalid raw window")
    v = caps.decode(packet)
    require(type(v) is list and len(v)==5 and type(v[3]) is list and type(v[4]) is list,"malformed counted window")
    identity,left,right,opened,values = v
    row, found = log.check_query_row(p.base,cut.directory,label,identity)
    if not found:
        require(left is None and right is None and not opened and not values,"extra occurrences in a certified gap")
        return ()
    slot,c = row.slot,row.head.ref.count
    require(uint(right) and right <= c and (left is None if latest else uint(left) and left <= right),
            "invalid occurrence boundaries")
    ranks = anchors(left,right,c)
    require(len(opened)==len(ranks),"unproven occurrence boundary")
    records = {r:p.read_event(cut,slot,r,w) for r,w in zip(ranks,opened,strict=True)}
    require((not right or records[right].pos < high) and (right == c or records[right+1].pos >= high),
            "incorrect upper occurrence boundary")
    if latest:
        needed = bool(right and records[right].pos >= low)
        require(len(values)==int(needed),"incorrect latest count")
        if not needed:
            return ()
        item = values[0]
        require(type(item) is list and len(item)==2 and uint(item[0]) and item[0]==records[right].pos and
                type(item[1]) is bytes and TreeHash.leaf(item[1])==records[right].leaf,"different latest record")
        return ((item[0],item[1]),)
    require((not left or records[left].pos < low) and len(values)==right-left,"incorrect lower boundary or result count")
    chain = records[left].chain if left else p.start(slot)
    last = records[left].pos if left else -1
    out = []
    for r,item in enumerate(values,left+1):
        require(type(item) is list and len(item)==2 and uint(item[0]) and low <= item[0] < high and last < item[0]
                and type(item[1]) is bytes,"invalid chronological raw contents")
        pos, data = item
        event = p.make(slot,r,pos,TreeHash.leaf(data),chain)
        last,chain = pos,event.chain
        out.append((pos,data))
    if right > left:
        require(event == records[right],"different terminal occurrence chain")
    return tuple(out)


def read_original(p,cut,size,raw_root,bridge,label,low,high,latest,packet):
    require(uint(size) and size <= cut.directory.size and uint(high) and high <= size,"window exceeds original cutoff")
    verify_consistency(size,cut.directory.size,raw_root,cut.directory.raw,bridge)
    return query(p,cut,label,low,high,latest,packet)


def check_archive_prefix(p,old,new,packet):
    v = caps.decode(packet)
    require(type(v) is list and len(v)==3 and v[0] == p.context and (old.directory.size != new.directory.size or old==new),
            "incorrect counted history endpoints")
    run_row_log.check_archive_prefix(p.base,old.directory,new.directory,v[1])
    p.engine.check_consistency(p.forest,old.events,new.events,v[2])
