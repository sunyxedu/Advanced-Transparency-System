"""Cold historical singletons across simultaneous updates and fully refreshed native snapshots."""

from dataclasses import dataclass

from coded_singleton_cones import best_bound, cone, requests
from native_archive_orbit import reverse_bits


@dataclass(frozen=True)
class Refresh:
    queries: int
    work_per_forest: int
    lower_words: int
    block_height: int
    stored_words: int
    point_joins: int


def refresh(height, epochs, budget):
    if height < 0 or epochs < 0 or budget < 0:
        raise ValueError('invalid full-refresh dimensions')
    def side_cost(j):
        return (1 << j)-1-j
    s = max(j for j in range(height+1) if side_cost(j) <= budget)
    upper = epochs*((1 << (height-s))-1)
    best = (0,0,0)
    for j in range(2,height+1):
        q = epochs << (height-j)
        work = side_cost(j)
        lower = max(0,q-q*budget//work)
        best = max(best,(lower,q,work))
    low,q,work = best
    return Refresh(q,work,low,s,upper,side_cost(s))


def batched(height, batch_bits, epochs, budget):
    if not 0 <= batch_bits <= height or epochs < 1 or budget < 0:
        raise ValueError('invalid original batch geometry')
    h = height-batch_bits
    b = 1 << batch_bits
    inner = best_bound(h,epochs,budget,disjoint_paths=True) if h > 1 else None
    macro = refresh(batch_bits,epochs,budget)
    # All selected micro-forests are disjoint across cells. Pool the budget before rounding.
    low = 0 if inner is None else max(0,b*inner.roots-b*inner.queries*budget//((1 << inner.depth)-1))
    full = epochs*sum(min(b,1 << (height-j)) for j in range(1,height))
    return dict(local_height=h, cells=b, lower_inner=low, lower_skeleton=macro.lower_words,
                lower=max(low,macro.lower_words), full_version_upper=full,
                depth=inner.depth if inner else 0)


def batched_requests(height, batch_bits, epochs, depth):
    """Yield old release, real global slot, and all hidden triples (level, site, last raw update)."""
    h = height-batch_bits
    b = 1 << batch_bits
    for t,slot,roots in requests(h,epochs,depth,disjoint_paths=True):
        for cell in range(b):
            def translate(root):
                return [(j,(cell << (h-j))+i,b*birth+reverse_bits(cell,batch_bits))
                        for j,i,birth in cone(h,t,root,depth)]
            global_slot = (cell << h)+slot
            yield t,global_slot,[translate(root) for root in roots]
