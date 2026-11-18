"""A compressed spatial radix with independently validated chronological edge summaries."""

from dataclasses import dataclass

from balance_radix_archive import SparseRow
from hash_replay_directory import Directory as BaseDirectory, PointLayout, Row as BaseRow
from packed_digit_runs import require
from peak_endpoints import Summary, leaf
from peak_table import EMPTY_STACK, Forest, Header, Point, point, settled, snapshot, update, verify_point


@dataclass(frozen=True, slots=True)
class Read:
    header: Header
    proof: Point
    child: object


class Layout(PointLayout):
    header_type = Header
    read_type = Read
    verify_point = staticmethod(verify_point)
    update_table = staticmethod(update)
    snapshot_header = staticmethod(settled)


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
