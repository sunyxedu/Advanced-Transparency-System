"""Bounded-box partial persistence for sorted pages and sampled Merkle witnesses."""

from collections import defaultdict
from dataclasses import dataclass

from packed_digit_runs import require
from snapshot_hash_archive import Head,Page,Snapshot
from vindex_history import uint


@dataclass(frozen=True,slots=True)
class Fields:
    page:Page
    hashes:dict


class Node:
    __slots__=("born","base","changes")

    def __init__(self,epoch,fields):
        self.born=epoch
        self.base=fields
        self.changes=[]

    def at(self,epoch):
        require(self.born<=epoch,"node was not allocated at the requested release")
        for t,v in reversed(self.changes):
            if t<=epoch:
                return v
        return self.base


class Access:
    __slots__=("node","hashes")

    def __init__(self,node,hashes):
        self.node,self.hashes=node,hashes

    def at(self,epoch):
        record=self.node.at(epoch)
        return record.hashes if self.hashes else record.page


class Persistent:
    """Store genuine child pointers in the historical root and each fixed-size physical page."""
    def __init__(self,stride,top,budget,levels,terms,raw_hashes,*,boxes=2):
        require(type(boxes) is int and boxes>=2,"insufficient history boxes for bounded-indegree copying")
        self.stride,self.top_level,self.budget,self.levels=stride,top,budget,levels
        self.terms,self.raw_hashes=terms,raw_hashes
        self.boxes=boxes
        self.nodes=[]
        self.history=[]
        self.samples=[]
        self.heads=[]
        self.parents={}
        self.reps={}
        self.current={}
        self.live_hashes={}
        self.edits=self.copies=self.redirections=0
        self.sealed=False

    def _allocate(self,pid,epoch,fields):
        self.reps[pid]=len(self.nodes)
        node=Node(epoch,fields)
        self.nodes.append(node)
        self.history.append(Access(node,False))
        self.samples.append(Access(node,True))

    def _write(self,pid,epoch,fields):
        old=self.reps.get(pid)
        if old is not None:
            node=self.nodes[old]
            if node.born==epoch:
                node.base=fields
                return False
            current=node.changes[-1][1] if node.changes else node.base
            if fields==current:
                return False
            if node.changes and node.changes[-1][0]==epoch:
                node.changes[-1]=epoch,fields
                return False
            if len(node.changes)<self.boxes:
                node.changes.append((epoch,fields))
                return False
        self._allocate(pid,epoch,fields)
        if old is not None:
            self.copies+=1
        return True

    def publish(self,head,edits,hashes):
        require(not self.sealed,"writer state has been released")
        epoch=len(self.heads)
        for pid in edits:
            old=self.current.get(pid)
            if old is not None and old.level:
                for child in old.slots:
                    if self.parents.get(child)==pid:
                        del self.parents[child]
        self.current.update(edits)
        self.live_hashes.update(hashes)
        for pid,page in edits.items():
            if page.level:
                for child in page.slots:
                    require(child not in self.parents,"two live parents for a native child")
                    self.parents[child]=pid
        modified=set(edits)|set(hashes)
        self.edits+=len(modified)
        # Establish handles for all new children before any shared parent points to them.
        for pid in modified:
            if pid not in self.reps:
                self._allocate(pid,epoch,None)
        todo=set(modified)
        while todo:
            pid=todo.pop()
            page=self.current[pid]
            if page.level:
                slots=tuple(self.reps[x] for x in page.slots)
                page=Page(page.level,slots,page.separators)
            moved=self._write(pid,epoch,Fields(page,self.live_hashes.get(pid,{})))
            parent=self.parents.get(pid)
            if moved and parent is not None:
                require(self.current[parent].level>page.level,"broken sorted page order")
                if parent not in modified:
                    self.redirections+=1
                todo.add(parent)
        self.heads.append(Head(head.size,head.count,head.digest,self.reps[head.page]))

    @classmethod
    def from_archive(cls,archive,*,boxes=2):
        changed=defaultdict(dict)
        saved=defaultdict(dict)
        for pid,versions in enumerate(archive.history):
            for t,p in zip(versions.dates,versions.values,strict=True):
                changed[t][pid]=p
        for pid,versions in enumerate(archive.samples):
            for t,p in zip(versions.dates,versions.values,strict=True):
                saved[t][pid]=p
        result=cls(archive.stride,archive.top_level,archive.budget,archive.levels,archive.terms,archive.raw_hashes,boxes=boxes)
        for t,head in enumerate(archive.heads):
            result.publish(head,changed[t],saved[t])
        return result

    def snapshot(self,epoch):
        require(uint(epoch) and epoch<len(self.heads),"unavailable sorted page version")
        return Snapshot(self,epoch)

    def finish(self):
        """Drop writer-only pointers when mounting an immutable historical archive for reads."""
        self.parents.clear()
        self.reps.clear()
        self.current.clear()
        self.live_hashes.clear()
        self.sealed=True
