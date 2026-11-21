"""Exact expected disclosed payload and minimal opaque siblings at a specified fixed-oracle error."""

from fractions import Fraction


def repetitions(bound,target):
    if not 0 < bound < 1 or type(target) is not int or target < 1:
        raise ValueError("invalid statistical knowledge target")
    p,d = bound.as_integer_ratio()
    def enough(s):
        return pow(p,s) << target <= pow(d,s)
    hi = 1
    while not enough(hi):
        hi *= 2
    lo = 0
    while hi-lo > 1:
        middle = (lo+hi)//2
        if enough(middle): hi = middle
        else: lo = middle
    return hi


def expected(q,nx,ny,ordinary,extra,s,*,dual,digest_bytes=32):
    if (q < 2 or q.bit_count() != 1 or nx < 1 or ny < 1 or 2*ny-1 > q or nx > q
            or min(ordinary,extra) < 0 or s < 1 or digest_bytes < 1):
        raise ValueError("invalid table dimensions, repetitions or hash width")
    cell_bytes = (q.bit_length()-1+7)//8
    missing = Fraction(q-1,q)**s
    if dual:
        opened = 2*q*(1-missing)
        payload = q*(1-missing)*(ny*ordinary+(2*ny-1)*extra+nx*(ordinary+extra))*cell_bytes
    else:
        opened = q*q*(1-missing*missing)
        payload = opened*(ordinary+extra)*cell_bytes
    siblings = 0
    width = 1
    while width < q:
        empty = Fraction(q-width,q)**s
        parent_empty = Fraction(q-2*width,q)**s
        subtrees = 2*q//width if dual else q*q//width
        siblings += subtrees*(empty-parent_empty)*(1 if dual else missing)
        width *= 2
    return opened,siblings,payload+digest_bytes*siblings


def priced(q,nx,ny,ordinary,extra,target,dual):
    if q < 8*max(nx,ny):
        raise ValueError("profile outside the proved error bound")
    error = Fraction(15,16) if dual else Fraction(max(2*ny-2,nx+ny-2),q)
    s = repetitions(error,target)
    opened,siblings,size = expected(q,nx,ny,ordinary,extra,s,dual=dual)
    return dict(repetitions=s,expected_opened=float(opened),expected_siblings=float(siblings),
                expected_payload_and_sibling_bytes=float(size))
