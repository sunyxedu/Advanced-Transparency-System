"""Compressed radix updates using only ordinary hashes and synchronous local batch replay."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from balance_radix import Head
from balance_radix_archive import SparseRow
from compact_balance_radix import Fork, Layout as Routes, Leaf
from hash_replay_batch import ABSENT, EMPTY, EMPTY_TAIL, Closing, Event, Header, base_hash, digest, open_slot, update
from packed_digit_runs import require


class DigestEncoding:
    @staticmethod
    def check(state):
        require(digest(state),"invalid child header digest")


@dataclass(frozen=True, slots=True)
class Hint:
    header: Header
    old: object
    closing: Closing | None


@dataclass(frozen=True, slots=True)
class Read:
    header: Header
    base: tuple
    events: tuple
    child: object


class RadixLayout:
    header_type = Header
    update_table = staticmethod(update)

    @staticmethod
    def snapshot_header(base):
        return Header(len(base),base_hash(base),0,EMPTY_TAIL)

    def __init__(self,width,bits):
        self.routes = Routes(width,bits,DigestEncoding())
        self.bits,self.width = bits,width
        self.domain = b"HTCHILD1"+pack(">HB",width,bits)

    def arity(self,level):
        return 1 << (self.bits if level else self.width-(self.routes.depth-1)*self.bits)

    def child_hash(self,child):
        return ABSENT if child is None else sha256(self.domain + self.routes.encoded(child)).digest()

    def fork(self,key,level,old,new):
        r = self.routes
        other = old.key if type(old) is Leaf else old.prefix
        split = r.depth-1-((other^key).bit_length()-1)//self.bits
        require(level < split < (r.depth if type(old) is Leaf else old.level),"invalid hash-table split")
        entries = tuple(sorted(((r.slot(other,split),old),(r.slot(key,split),new)),key=lambda pair:pair[0]))
        base = tuple((j,self.child_hash(value)) for j,value in entries)
        header = self.snapshot_header(base)
        return Fork(split,r.prefix(key,split),header.seal()),entries

    def rewrite(self,root,key,hints,head):
        """Check a path of speculative writes; the caller checks the terminal posting increment."""
        r = self.routes
        r.check_key(key)
        require(digest(root) and type(head) is Head and type(hints) is tuple and
                0 < len(hints) <= r.depth,"invalid hash-table write")
        expected,level,stack = root,0,[]
        for i,frame in enumerate(hints):
            require(type(frame) is Hint and type(frame.header) is self.header_type and frame.header.seal() == expected,
                    "unbound hash-table header")
            prefix,slot,old = r.prefix(key,level),r.slot(key,level),frame.old
            r.check_slot(level,prefix,slot,old)
            stack.append((level,prefix,slot,frame))
            if not r.descends(old,key):
                require(i+1 == len(hints),"extra hash-table write hints")
                break
            level,expected = old.level,old.state
        else:
            raise ValueError("missing terminal hash-table hint")
        prior = old.head if type(old) is Leaf and old.key == key else None
        new = Leaf(key,head)
        born = None
        if old is not None and prior is None:
            new,entries = self.fork(key,level,old,new)
            born = (new.level,new.prefix,entries)
        edits = []
        for level,prefix,slot,frame in reversed(stack):
            event = Event(slot,self.child_hash(frame.old),self.child_hash(new))
            header = self.update_table(self.arity(level),frame.header,event,frame.closing)
            edits.append((level,prefix,event,new,header))
            new = Fork(level,prefix,header.seal())
        return new.state,prior,born,edits

class PointLayout(RadixLayout):
    """Spatial routing for tables with one proof at each visited slot."""

    def open(self,root,key,evidence):
        r = self.routes
        r.check_key(key)
        require(digest(root) and type(evidence) is tuple and 0 < len(evidence) <= r.depth,
                "invalid radix point query")
        expected,level = root,0
        for i,row in enumerate(evidence):
            require(type(row) is self.read_type and type(row.header) is self.header_type and
                    row.header.seal()==expected, "unbound queried table header")
            slot = r.slot(key,level)
            r.check_slot(level,r.prefix(key,level),slot,row.child)
            self.verify_point(self.arity(level),row.header,slot,self.child_hash(row.child),row.proof)
            if not r.descends(row.child,key):
                require(i+1 == len(evidence),"extra radix point levels")
                return row.child.head if type(row.child) is Leaf and row.child.key == key else None
            expected,level = row.child.state,row.child.level
        raise ValueError("missing queried child table")


class Layout(RadixLayout):
    def open(self,root,key,evidence):
        r = self.routes
        r.check_key(key)
        require(digest(root) and type(evidence) is tuple and 0 < len(evidence) <= r.depth,
                "invalid hash-table read")
        expected,level = root,0
        for i,row in enumerate(evidence):
            require(type(row) is Read and type(row.header) is Header and row.header.seal() == expected,
                    "unbound queried snapshot")
            slot = r.slot(key,level)
            actual = open_slot(self.arity(level),row.header,slot,row.base,row.events)
            r.check_slot(level,r.prefix(key,level),slot,row.child)
            require(self.child_hash(row.child) == actual,"wrong queried child descriptor")
            if not r.descends(row.child,key):
                require(i+1 == len(evidence),"extra hash-table reads")
                return row.child.head if type(row.child) is Leaf and row.child.key == key else None
            expected,level = row.child.state,row.child.level
        raise ValueError("missing child table")

    def rewind(self,before,key,hints,head,query,evidence):
        """Transport a successful point opening to the root immediately before a write."""
        after,previous,_,edits = self.rewrite(before,key,hints,head)
        new_answer = self.open(after,query,evidence)
        r = self.routes
        newer,level = {},0
        for row in evidence:
            newer[level,r.prefix(query,level)] = row
            if r.descends(row.child,query):
                level = row.child.level
        changes = {(level,prefix):(frame,event) for frame,(level,prefix,event,_,_) in
                   zip(hints,reversed(edits),strict=True)}
        previous_proof,level = [],0
        while True:
            address = level,r.prefix(query,level)
            require(address in newer,"existing queried fork disappeared")
            row = newer[address]
            if address in changes:
                frame,event = changes[address]
                slot = r.slot(query,level)
                if frame.closing is None:
                    require(row.events and row.events[-1] == event,"different final tail event")
                    base,events = row.base,row.events[:-1]
                else:
                    base = tuple((j,v) for j,v in frame.closing.union if v != ABSENT)
                    events = frame.closing.events
                child = frame.old if slot == event.slot else row.child
                row = Read(frame.header,base,events,child)
            previous_proof.append(row)
            if not r.descends(row.child,query):
                break
            level = row.child.level
        previous_proof = tuple(previous_proof)
        old_answer = self.open(before,query,previous_proof)
        if key == query:
            require(old_answer == previous and new_answer == head,"inconsistent target head transition")
        else:
            require(new_answer == old_answer,"unrelated posting changed")
        return previous_proof


class Row:
    def __init__(self,layout,entries=()):
        self.layout = layout
        self.children = SparseRow(entries)
        self.base = self.snapshot()
        self.header = Header(len(self.base),base_hash(self.base),0,EMPTY_TAIL)
        self.pending = []

    def snapshot(self):
        return tuple((j,self.layout.child_hash(v)) for j,v in zip(self.children.slots,self.children.edges))

    def read(self,slot,child):
        return Read(self.header,self.base,tuple(self.pending),child)

    def closing(self,slot):
        if len(self.pending)+1 < max(1,self.header.occupied):
            return None
        start = dict(self.base)
        slots = sorted(set(start) | {e.slot for e in self.pending} | {slot})
        ranks = {j:i for i,j in enumerate(slots)}
        return Closing(tuple((j,start.get(j,ABSENT)) for j in slots),tuple(self.pending),
                       tuple(ranks[e.slot] for e in self.pending)+(ranks[slot],))

    def install(self,event,child,header):
        self.children.set(event.slot,child)
        if header.pending:
            self.pending.append(event)
        else:
            self.base = self.snapshot()
            self.pending = []
        self.header = header


class Directory:
    row_type = Row

    def __init__(self,layout):
        self.layout = layout
        self.rows = {(0,0):self.row_type(layout)}

    @property
    def root(self):
        return self.rows[0,0].header.seal()

    def _walk(self,key,reading):
        r = self.layout.routes
        r.check_key(key)
        level,proof = 0,[]
        while True:
            row = self.rows[level,r.prefix(key,level)]
            slot = r.slot(key,level)
            child = row.children.get(slot)
            if reading:
                proof.append(row.read(slot,child))
            else:
                proof.append(Hint(row.header,child,row.closing(slot)))
            if not r.descends(child,key):
                return tuple(proof)
            level = child.level

    def open(self,key):
        return self._walk(key,True)

    def put(self,key,head):
        hints = self._walk(key,False)
        root,old,born,edits = self.layout.rewrite(self.root,key,hints,head)
        if born is not None:
            level,prefix,entries = born
            require((level,prefix) not in self.rows,"duplicate hash-table birth")
            self.rows[level,prefix] = self.row_type(self.layout,entries)
        for level,prefix,event,child,header in edits:
            self.rows[level,prefix].install(event,child,header)
        require(root == self.root,"hash-table archive diverged")
        return hints,old
