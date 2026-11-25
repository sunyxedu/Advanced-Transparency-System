"""One cumulative ordered root per genuine issuance, certified by the old root and original delta."""

from heapq import merge

from issued_catalog_splice import current
from issued_catalog_splice import multiway
from catalog_splice_height import refine_height
from ordered_catalog_receipt import _decode, _encode, digest
from ordered_catalog_splice import assemble
from packed_digit_runs import require


def base_mode(mode):
    kind = mode.removeprefix('single-')
    if kind in ('cap2','cap4'):
        return kind
    require(kind in ('splice','patricia','cartesian','avl','avl-runs','avl-batched'), 'invalid cumulative catalogue policy')
    return 'published-'+kind


def limit(n,policy):
    return (n-1).bit_length()+(2 if policy == 'cap2' else 4)


def publish(old,incoming,mode):
    method = base_mode(mode)
    require(len(old) <= 1,'multiple earlier cumulative roots')
    if not incoming:
        return list(old),b'',dict(joins=0,old_splits=0,old_pieces=0,old_touched=0)
    n = len(incoming)+sum(v.head.n for v in old)
    if method in ('cap2','cap4'):
        fresh = sorted(incoming,key=lambda v:v.head.lo)
        base = multiway(old,fresh)
        chosen = refine_height(base,limit(n,method))
        root = assemble([v for _,v in chosen])
        survivors = {v for i,v in chosen if i < len(old)}
        cut = _encode(old,survivors) if old else b''
        return [root],cut,dict(joins=len(chosen)-1,old_splits=len(survivors)-len(old),old_pieces=len(survivors),
                               voluntary_splits=len(chosen)-len(base),old_touched=len(old))
    known,opened = set(old),set()
    def split(v):
        if v in known and v not in opened:
            opened.add(v)
            known.update((v.left,v.right))
    roots,work = current(old,incoming,[n],method,split)
    receipt = _encode(old,known-opened) if old else b''
    return roots,receipt,dict(joins=work,old_splits=len(opened),old_pieces=len(known)-len(opened),old_touched=len(old))


def verify(n,old_pins,incoming,packet,mode,*,claimed=None):
    method = base_mode(mode)
    require(type(n) is int and n >= 0 and len(old_pins) == int(n != 0),'wrong prior cumulative extent')
    if not incoming:
        require(not packet and (claimed is None or list(old_pins) == list(claimed)),'spurious cumulative update')
        return list(old_pins),0
    if n:
        material = _decode(old_pins,packet)
        old = [v for v,_ in material]
        require(old[0].head.n == n,'different old cumulative row count')
    else:
        require(not packet,'unrelated genesis cut')
        old = []
    if method in ('cap2','cap4'):
        fresh = sorted(incoming,key=lambda v:v.head.lo)
        # The issuer may have refined a pure old piece to meet the height constraint.
        pieces = list(merge(material[0][1] if n else [],fresh,key=lambda v:v.head.lo))
        require(all(a.head.hi < b.head.lo for a,b in zip(pieces,pieces[1:])),'overlapping cumulative output')
        root = assemble(pieces)
        require(root.head.n == n+len(incoming) and root.head.height <= limit(root.head.n,method),
                'new cumulative root violates its registered height bound')
        nodes,work = [root],len(pieces)-1
    else:
        nodes,work = current(old,incoming,[n+len(incoming)],method)
    roots = [digest(v) for v in nodes]
    require(claimed is None or list(claimed) == roots, 'different cumulative sorted checkpoint')
    return roots,work
