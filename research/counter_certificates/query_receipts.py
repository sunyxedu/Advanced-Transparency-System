"""Exact batch byte choice between catalogue-only answers and opening one additional directory receipt."""

from packed_digit_runs import require


def choose(source_only,with_view,view_bytes):
    require(type(view_bytes) is int and view_bytes>=0 and len(source_only)==len(with_view)
            and all(type(b) is int and b>=0 for costs in (source_only,with_view) for b in costs),"invalid reply costs")
    total=sum(source_only)
    picks=tuple(i for i,(a,b) in enumerate(zip(source_only,with_view,strict=True)) if b<a)
    gain=sum(source_only[i]-with_view[i] for i in picks)
    if gain<=view_bytes:
        return total,()
    return total-gain+view_bytes,picks
