"""Compile only new published peaks from arbitrary old peak shapes and an authenticated raw batch."""

from heapq import heappop, heappush

from catalog_splice_epoch import peak_sizes, untouched
from catalog_splice_height import exact_fit
from ordered_catalog_receipt import _decode, _encode, digest
from ordered_catalog_splice import assemble, balanced, parent
from packed_digit_runs import require


def multiway(old, fresh, split=None):
    """Find maximal reusable old pieces. A fresh item has no preissued catalogue ancestry."""
    queues = [[v] for v in old]+[list(reversed(fresh))]
    heap = []
    for side,q in enumerate(queues):
        if q:
            heappush(heap,(q[-1].head.lo,side))
    result = []
    while heap:
        _,side = heappop(heap)
        q = queues[side]
        v = q.pop()
        boundary = heap[0][0] if heap else None
        while boundary is not None and v.head.hi >= boundary:
            require(v.head.lo < boundary and v.left is not None and v.right is not None,
                    'duplicate coordinate or missing earlier subtree')
            if split is not None:
                split(v)
            q.append(v.right)
            v = v.left
        result.append((side,v))
        if q:
            heappush(heap,(q[-1].head.lo,side))
    return result


def current(old,incoming,spans,mode,split=None):
    require(mode in ('published-splice','published-perfect','published-patricia','published-avl','published-avl-runs',
                     'published-cartesian','published-avl-batched'), 'unsupported actual-issuance catalogue policy')
    from catalog_splice_controls import patricia, cartesian
    from grouped_catalog_control import avl_catalog,avl_runs
    alternatives = {'published-patricia':patricia,'published-cartesian':cartesian,
                    'published-avl':avl_catalog,'published-avl-runs':avl_runs}
    result = []
    work = consumed = 0
    def counted(a,b):
        nonlocal work
        work += 1
        return parent(a,b)
    for size in spans:
        n = size-sum(v.head.n for v in old)
        require(n >= 0,'old peaks do not fit first new issuance')
        fresh = sorted(incoming[consumed:consumed+n],key=lambda v:v.head.lo)
        require(len(fresh) == n and all(a.head.lo < b.head.lo for a,b in zip(fresh,fresh[1:])),
                'missing or repeated original source coordinates')
        consumed += n
        if mode == 'published-avl-batched':
            from catalog_run_balancing import many
            pieces = multiway(old,fresh,split)
            root,extra = many(old,fresh,pieces,split,counted)
            work += extra
        elif mode not in alternatives:
            pieces = multiway(old,fresh,split) if old else [(0,v) for v in fresh]
            if mode == 'published-perfect':
                pieces = exact_fit(pieces,on_split=split)
            root = assemble([v for _,v in pieces])
            work += len(pieces)-1
        else:
            control = alternatives[mode]
            pool = list(old)
            if fresh:
                # Origin items are known to the checker. Build its canonical fresh run in one epoch.
                if mode.startswith('published-avl'):
                    root = balanced(fresh)
                    work += len(fresh)-1
                else:
                    from catalog_splice_controls import fresh_directory
                    root = fresh_directory(fresh,mode,counted)
                pool.append(root)
            while len(pool) > 1:
                joined = [control(a,b,split,counted) for a,b in zip(pool[::2],pool[1::2])]
                if len(pool)%2:
                    joined.append(pool[-1])
                pool = joined
            root = pool[0]
        require(root is not None and root.head.n == size,'wrong newly issued peak width')
        result.append(root)
        old = []
    require(consumed == len(incoming),'incomplete original epoch')
    return result,work


def publish(old,incoming,mode='published-splice'):
    n = sum(v.head.n for v in old)
    require([v.head.n for v in old] == peak_sizes(n),'incorrect prior time forest')
    keep = untouched(n,len(incoming))
    touched = old[keep:]
    known,opened = set(touched),set()
    def split(v):
        if v in known and v not in opened:
            opened.add(v)
            known.update((v.left,v.right))
    suffix,work = current(touched,incoming,peak_sizes(n+len(incoming))[keep:],mode,split)
    packet = _encode(touched,known-opened) if touched else b''
    f = len(known)-len(opened)
    if mode == 'published-splice':
        require(work == len(incoming)+f-len(suffix), 'incorrect minimum fresh connector tariff')
    return [*old[:keep],*suffix],packet,dict(joins=work,old_splits=len(opened),old_pieces=f,
                                             old_touched=len(touched))


def verify(n,old_pins,incoming,packet,mode='published-splice',*,claimed=None):
    sizes = peak_sizes(n)
    require(len(sizes) == len(old_pins), 'wrong authenticated chronological frontier')
    keep = untouched(n,len(incoming))
    if keep < len(sizes):
        old = [v for v,_ in _decode(old_pins[keep:],packet)]
        require([v.head.n for v in old] == sizes[keep:],'incorrect old normalized peak')
    else:
        require(not packet,'unnecessary old material')
        old = []
    tail,work = current(old,incoming,peak_sizes(n+len(incoming))[keep:],mode)
    roots = [*old_pins[:keep],*[digest(v) for v in tail]]
    require(claimed is None or roots == list(claimed),'unrelated published directory')
    return roots,work
