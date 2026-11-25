"""Run the deterministic fully ordered AVL controls through the original epoch-cut protocol."""

from catalog_splice_epoch import peak_sizes,untouched
from grouped_catalog_control import avl_catalog,avl_runs
from ordered_catalog_receipt import _decode,_encode,digest
from ordered_catalog_splice import parent
from packed_digit_runs import require


def carries(peaks,incoming,mode,read=None,finished=None):
    require(mode in ('avl-split','avl-runs'),'unknown flat AVL strategy')
    combine=avl_catalog if mode=='avl-split' else avl_runs
    joins=0
    def make(a,b):
        nonlocal joins
        joins+=1
        return parent(a,b)
    roots=list(peaks)
    for v in incoming:
        require(v.head.n==1,'unapproved source block instead of an individual occurrence')
        while roots and roots[-1].head.n==v.head.n:
            l,r=roots.pop(),v
            v=combine(l,r,read,make)
            if finished is not None:
                finished(l,r,v,None)
        roots.append(v)
    return roots,joins


def publish(old,incoming,mode='avl-split',*,finished=None):
    n=sum(v.head.n for v in old)
    require([v.head.n for v in old]==peak_sizes(n),'incorrect old calendar')
    keep=untouched(n,len(incoming))
    active=old[keep:]
    known,opened=set(active),set()
    def expose(v):
        if v in known and v not in opened:
            opened.add(v)
            known.update((v.left,v.right))
    tail,work=carries(active,incoming,mode,expose,finished)
    packet=_encode(active,known-opened) if active else b''
    return list(old[:keep])+tail,packet,dict(joins=work,old_splits=len(opened),
                                             old_pieces=len(known)-len(opened),old_touched=len(active))


def verify(n,pins,incoming,packet,mode='avl-split',*,claimed=None):
    size=peak_sizes(n)
    keep=untouched(n,len(incoming))
    require(len(size)==len(pins),'wrong old raw size')
    if keep<len(size):
        active=[v for v,_ in _decode(pins[keep:],packet)]
        require([v.head.n for v in active]==size[keep:],'old peak span mismatch')
    else:
        require(not packet,'irrelevant old source evidence')
        active=[]
    tail,work=carries(active,incoming,mode)
    out=list(pins[:keep])+[digest(t) for t in tail]
    require(claimed is None or out==list(claimed),'wrong newly issued native AVL root')
    return out,work
