"""One cumulative ordered root per genuine issuance, certified by the old root and original delta."""

from issued_catalog_splice import current
from ordered_catalog_receipt import _decode, _encode, digest
from packed_digit_runs import require


def base_mode(mode):
    kind = mode.removeprefix('single-')
    require(kind in ('splice','patricia','cartesian','avl','avl-runs','avl-batched'), 'invalid cumulative catalogue policy')
    return 'published-'+kind


def publish(old,incoming,mode):
    method = base_mode(mode)
    require(len(old) <= 1,'multiple earlier cumulative roots')
    if not incoming:
        return list(old),b'',dict(joins=0,old_splits=0,old_pieces=0,old_touched=0)
    known,opened = set(old),set()
    def split(v):
        if v in known and v not in opened:
            opened.add(v)
            known.update((v.left,v.right))
    n = len(incoming)+sum(v.head.n for v in old)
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
        old = [v for v,_ in _decode(old_pins,packet)]
        require(old[0].head.n == n,'different old cumulative row count')
    else:
        require(not packet,'unrelated genesis cut')
        old = []
    nodes,work = current(old,incoming,[n+len(incoming)],method)
    roots = [digest(v) for v in nodes]
    require(claimed is None or list(claimed) == roots, 'different cumulative sorted checkpoint')
    return roots,work
