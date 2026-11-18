"""A compressed spatial radix with independently validated chronological edge summaries."""

from dataclasses import dataclass

from balance_radix_archive import SparseRow
from compact_balance_radix import Leaf
from hash_replay_batch import digest
from hash_replay_directory import Directory as BaseDirectory, RadixLayout, Row as BaseRow
from packed_digit_runs import require
from peak_endpoints import Summary, leaf
from peak_table import EMPTY_STACK, Forest, Header, Point, point, settled, snapshot, update, verify_point


@dataclass(frozen=True, slots=True)
class Read:
    header: Header
    proof: Point
    child: object


class Layout(RadixLayout):
    header_type = Header
    update_table = staticmethod(update)
    snapshot_header = staticmethod(settled)

    def open(self,root,key,evidence):
        r = self.routes
        r.check_key(key)
        require(digest(root) and type(evidence) is tuple and 0 < len(evidence) <= r.depth,
                "invalid boundary-peak query")
        expected,level = root,0
        for i,row in enumerate(evidence):
            require(type(row) is Read and type(row.header) is Header and row.header.seal()==expected,
                    "unbound boundary-peak header")
            slot = r.slot(key,level)
            r.check_slot(level,r.prefix(key,level),slot,row.child)
            verify_point(self.arity(level),row.header,slot,self.child_hash(row.child),row.proof)
            if not r.descends(row.child,key):
                require(i+1 == len(evidence),"extra boundary-peak levels")
                return row.child.head if type(row.child) is Leaf and row.child.key == key else None
            expected,level = row.child.state,row.child.level
        raise ValueError("missing boundary-peak child")


class Row(BaseRow):
    def __init__(self,layout,entries=()):
        self.layout = layout
        self.children = SparseRow(entries)
        self.pending = []
        self.forest = Forest()
        self.base = self.snapshot()
        bitmap,self.tree = snapshot(self.base,True)
        self.header = Header(bitmap,self.tree.root(),0,0,EMPTY_STACK.root)

    def read(self,slot,child):
        return Read(self.header,point(self.header,self.tree,self.forest,slot,self.layout.child_hash(child)),child)

    def closing(self,slot):
        if self.header.pending+1 == max(1,self.header.occupied):
            return super().closing(slot)
        return self.forest.carry(slot)

    def install(self,event,child,header):
        self.children.set(event.slot,child)
        if header.pending:
            self.pending.append(event)
            self.forest.append(leaf(event,1<<self.layout.bits))
            require(self.forest.roots[-1]==Summary(header.touched,header.stack),"archive peak stack diverged")
        else:
            self.base = self.snapshot()
            bitmap,self.tree = snapshot(self.base,True)
            require(bitmap==header.bitmap and self.tree.root()==header.base,"archive snapshot diverged")
            self.forest = Forest()
            self.pending = []
        self.header = header


class Directory(BaseDirectory):
    row_type = Row
