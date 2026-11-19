"""Queue raw rows by incoming sorted fragment, with one binding hash per fragment."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import packet_runs as runs
from packed_digit_runs import require


def extend(state,part):
    if not part:
        return state
    h=sha256(b"PDFRAG01"+state.stack+pack(">I",len(part)))
    for v in part:
        h.update(v.encode())
    return runs.Queue(state.size+len(part),h.digest())


def contents(size,root,groups):
    require(type(groups) is tuple and len(groups)<=size,"invalid fragment list")
    queue=runs.EMPTY
    flat=[]
    for part in groups:
        require(type(part) is tuple and 0<len(part)<=size-queue.size and
                all(x.order<y.order for x,y in zip(part,part[1:])),"invalid sorted source fragment")
        queue=extend(queue,part)
        flat.extend(part)
    require(queue.size==size and queue.stack==root,"fragment list does not match committed queue")
    return flat


@dataclass(frozen=True,slots=True)
class Merge:
    groups: tuple
    order: tuple


def release(size,root,proof):
    require(type(proof) is Merge,"missing fragment merge")
    flat=contents(size,root,proof.groups)
    if len(proof.groups)<=1:
        require(proof.order==(),"redundant old permutation")
        return flat
    return runs.sorted_rows(flat,proof.order)


def lookup(size,root,key,lo,hi,latest,groups):
    found=tuple(v for v in contents(size,root,groups) if v.key==key and lo<=v.position<hi)
    require(all(x.position<y.position for x,y in zip(found,found[1:])),"misordered fragment history")
    return found[-1:] if latest else found


class Archive:
    def __init__(self):
        self.parts=[]
        self.state=runs.EMPTY

    @property
    def root(self):
        return self.state.stack

    def append(self,part):
        if part:
            rows=tuple(part)
            self.parts.append(rows)
            self.state=extend(self.state,rows)

    def open(self,key,lo,hi,latest):
        return tuple(self.parts)

    def merge(self):
        groups=tuple(self.parts)
        if len(groups)<=1:
            return Merge(groups,()),groups[0] if groups else ()
        flat=[v for part in groups for v in part]
        order=tuple(sorted(range(len(flat)),key=lambda i:flat[i].order))
        return Merge(groups,order),runs.sorted_rows(flat,order)
