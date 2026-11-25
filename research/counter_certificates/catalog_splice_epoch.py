"""Authenticate every catalogue closed in a raw issuance from one cut of the old temporal peaks."""

from catalog_splice_height import exact_fit
from ordered_catalog_receipt import digest, _decode, _encode
from ordered_catalog_splice import assemble, coarsest
from packed_digit_runs import require


def peak_sizes(n):
    require(type(n) is int and 0 <= n < 1 << 64, 'invalid normalized history length')
    return [1 << j for j in reversed(range(n.bit_length())) if n >> j & 1]


def untouched(n, added):
    before,after = peak_sizes(n),peak_sizes(n+added)
    return next((i for i,(a,b) in enumerate(zip(before,after)) if a != b), min(len(before),len(after)))


def carries(peaks, incoming, mode, *, split=None, finished=None):
    require(mode in ('splice','perfect','patricia','cartesian','avl','avl-runs','avl-batched'),
            'unknown ordered catalogue merge plan')
    work = 0
    stack = list(peaks)
    if mode not in ('splice','perfect'):
        from catalog_splice_controls import patricia, cartesian
        from grouped_catalog_control import avl_catalog, avl_runs
        from catalog_run_balancing import avl_batched
        from ordered_catalog_splice import parent
        control = {'patricia':patricia,'cartesian':cartesian,'avl':avl_catalog,'avl-runs':avl_runs,
                   'avl-batched':avl_batched}[mode]
        def counted(a,b):
            nonlocal work
            work += 1
            return parent(a,b)
    for v in incoming:
        require(v.head.n == 1, 'splicing requires individual approved source rows')
        while stack and stack[-1].head.n == v.head.n:
            left = stack.pop()
            right = v
            if mode in ('splice','perfect'):
                pieces = coarsest(left,right,on_split=split)
                if mode == 'perfect':
                    pieces = exact_fit(pieces,on_split=split)
                v = assemble([p for _,p in pieces])
                work += len(pieces)-1
            else:
                v = control(left,right,split,counted)
                pieces = None
            if finished is not None:
                finished(left,right,v,pieces)
        stack.append(v)
    return stack,work


def publish(old,incoming,mode='splice',*,finished=None):
    n = sum(x.head.n for x in old)
    require([x.head.n for x in old] == peak_sizes(n), 'incorrect chronological old catalogue spans')
    keep = untouched(n,len(incoming))
    active = old[keep:]
    known,opened = set(active),set()
    def split(v):
        if v in known and v not in opened:
            opened.add(v)
            known.update((v.left,v.right))
    tail,work = carries(active,incoming,mode,split=split,finished=finished)
    result = list(old[:keep])+tail
    require([v.head.n for v in result] == peak_sizes(n+len(incoming)), 'incomplete original chronology')
    packet = _encode(active,known-opened) if active else b''
    return result,packet,dict(joins=work, old_splits=len(opened), old_pieces=len(known)-len(opened),
                              old_touched=len(active))


def verify(n,old_pins,incoming,packet,mode='splice',*,claimed=None):
    sizes = peak_sizes(n)
    require(len(sizes) == len(old_pins), 'wrong previous forest')
    keep = untouched(n,len(incoming))
    active = old_pins[keep:]
    if active:
        old = [node for node,_ in _decode(active,packet)]
        require([v.head.n for v in old] == sizes[keep:], 'wrong normalized span at an authenticated old peak')
    else:
        require(not packet, 'unneeded old catalogue disclosure')
        old = []
    tail,work = carries(old,incoming,mode)
    roots = list(old_pins[:keep])+[digest(v) for v in tail]
    require(sizes[:keep]+[v.head.n for v in tail] == peak_sizes(n+len(incoming)), 'wrong new peak sizes')
    require(claimed is None or roots == list(claimed), 'wrong newly issued ordered catalogues')
    return roots,work
