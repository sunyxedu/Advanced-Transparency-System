"""Open only preexisting native subtrees needed across a sequence of approved releases."""

from catalog_splice_epoch import peak_sizes, untouched
from issued_catalog_splice import current
from ordered_catalog_receipt import _decode, _encode, digest
from packed_digit_runs import require


def _run(n, roots, frames, split):
    outputs = []
    joins = 0
    for incoming in frames:
        keep = untouched(n,len(incoming))
        spans = peak_sizes(n+len(incoming))
        require(all(v is not None for v in roots[keep:]),"unopened earlier peak was retired")
        tail,work = current(roots[keep:],incoming,spans[keep:],"published-splice",split)
        roots = roots[:keep]+tail
        outputs.append(roots)
        joins += work
        n += len(incoming)
    return outputs,joins


def prove(old,frames):
    n = sum(v.head.n for v in old)
    require([v.head.n for v in old]==peak_sizes(n),"not the original peak forest")
    keep = untouched(n,sum(map(len,frames)))
    retired = old[keep:]
    known,opened = set(retired),set()
    def visit(v):
        if v in known and v not in opened:
            opened.add(v)
            known.update((v.left,v.right))
    views,_ = _run(n,list(old),frames,visit)
    return _encode(retired,known-opened) if retired else b"",views


def verify(n,pins,frames,packet):
    sizes = peak_sizes(n)
    require(len(pins)==len(sizes),"incorrect prior peak count")
    keep = untouched(n,sum(map(len,frames)))
    require(keep<len(sizes) or not packet,"extraneous prior tree opening")
    reopened = _decode(pins[keep:],packet) if keep<len(sizes) else []
    decoded = [root for root,_ in reopened]
    require([root.head.n for root in decoded]==sizes[keep:],"incorrect prior peak widths")
    known,used = set(decoded),set()
    def visit(v):
        if v in known and v not in used:
            used.add(v)
            known.update((v.left,v.right))
    material,joins = _run(n,[None]*keep+decoded,frames,visit)
    pieces = sum(len(parts) for _,parts in reopened)
    require(len(used) == pieces-len(decoded),"unused old subtrees in shared cut")
    results = [[*pins[:keep],*[digest(node) for node in roots[keep:]]] for roots in material]
    return results,dict(initial_peaks_opened=len(decoded),old_native_pieces=pieces,
                        old_native_sha=3*pieces-2*len(decoded),connectors=joins)
