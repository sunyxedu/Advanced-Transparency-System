"""Coalesce the private carries of a sorted fragment inside one indivisible page invocation."""

from dataclasses import dataclass

import packet_runs as runs
from packed_digit_runs import require


def plan(shape, before, count):
    end = before+count
    require(count>0 and 0<=before<end<shape.limit,"fragment crosses a freeze")
    lo,hi,unit,largest = before,end,1,1
    for base in shape.bases:
        lo,left = divmod(lo,base)
        hi,right = divmod(hi,base)
        if left!=right:
            largest=unit
        unit *= base
        if not hi:
            break
    old = before%largest
    total = old+count
    widths = (largest,)*(total//largest) + shape.pieces(total%largest)
    return shape.pieces(old), widths


@dataclass(frozen=True, slots=True)
class Splice:
    rest: bytes
    consumed: tuple
    order: tuple


def verify(shape,queue,fragment,proof):
    queue.check(shape.limit)
    require(all(x.order<y.order for x,y in zip(fragment,fragment[1:])),"unsorted new fragment")
    old,widths = plan(shape,queue.size,len(fragment))
    used = 0
    stack = queue.stack
    if old:
        require(type(proof) is Splice and runs.digest(proof.rest) and type(proof.consumed) is tuple and
                len(proof.consumed)==len(old),"missing straddling run")
        flat = []
        check = proof.rest
        for n,part in zip(old,proof.consumed,strict=True):
            require(type(part) is tuple and len(part)==n,"wrong spliced suffix")
            check = runs.push(check,n,runs.index(part).root())
            flat.extend(part)
        require(check==queue.stack,"unbound former fragment suffix")
        used = widths[0]-len(flat)
        flat.extend(fragment[:used])
        ordered = runs.sorted_rows(flat,proof.order)
        stack = runs.push(proof.rest,widths[0],runs.index(ordered).root())
        widths = widths[1:]
    else:
        require(proof is None,"unnecessary straddling witness")
    for n in widths:
        stack = runs.push(stack,n,runs.index(fragment[used:used+n]).root())
        used += n
    require(used==len(fragment),"fragment not consumed exactly")
    return runs.Queue(queue.size+used,stack)


def add(archive,fragment):
    old,widths = plan(archive.geometry,archive.state.size,len(fragment))
    used,new,proof = 0,[],None
    if old:
        groups = tuple(node.rows for node in archive.runs[-len(old):])
        assert tuple(map(len,groups))==old
        flat = [v for part in groups for v in part]
        used = widths[0]-len(flat)
        flat.extend(fragment[:used])
        order = tuple(sorted(range(len(flat)),key=lambda i:flat[i].order))
        del archive.runs[-len(old):]
        del archive.roots[-len(old):]
        proof = Splice(archive.roots[-1],groups,order)
        new.append(runs.sorted_rows(flat,order))
        widths = widths[1:]
    for n in widths:
        new.append(tuple(fragment[used:used+n]))
        used += n
    require(used==len(fragment),"native fragment length")
    for part in new:
        node = runs.Run(part)
        archive.runs.append(node)
        archive.roots.append(runs.push(archive.roots[-1],len(part),node.tree.root()))
    archive.state = runs.Queue(archive.state.size+used,archive.roots[-1])
    return proof
