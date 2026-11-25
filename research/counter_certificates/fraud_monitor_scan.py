"""Discover a first differing row from two fully available, authenticated native catalogue tapes."""

from heapq import merge
from itertools import zip_longest

from cbor2 import CBORDecodeError
from fraud_catalogue_claim import signed_assertion
from ordered_catalog_receipt import _decode,_encode
from packed_digit_runs import require


def full_cut(roots):
    leaves=set()
    stack=[v for v in roots if v is not None]
    while stack:
        node=stack.pop()
        if node.head.n==1:
            leaves.add(node)
        else:
            stack.extend((node.left,node.right))
    return _encode(roots,leaves)


def complete_rows(pins,packet):
    parts=_decode(pins,packet)
    require(all(v.head.n==1 for _,row in parts for v in row),'discovery transcript withheld rows')
    return merge(*(row for _,row in parts),key=lambda v:v.head.lo)


def first_difference(pub,scope,msg,sig,source_cut,candidate_cut):
    count,root=signed_assertion(pub,scope,msg,sig)
    if count!=scope.expected_count:
        return {'status':'declared-count','compared':0}
    try:
        actual=complete_rows(scope.new_peaks,source_cut)
    except (ValueError,TypeError,IndexError,CBORDecodeError):
        return {'status':'source-unavailable','compared':0}
    try:
        proposed=complete_rows((root,),candidate_cut)
    except (ValueError,TypeError,IndexError,CBORDecodeError):
        # Malicious transport or a refusal conveys no culpable signed preimage.
        return {'status':'candidate-unavailable','compared':0}
    checked=0
    for v,w in zip_longest(actual,proposed):
        checked+=1
        if w is None or (v is not None and v.head.lo<w.head.lo):
            return {'status':'source-row','coordinate':v.head.lo,'compared':checked}
        if v is None or w.head.lo<v.head.lo:
            status='outside' if w.head.lo[1]>=scope.new_raw else 'extra-row'
            return {'status':status,'coordinate':w.head.lo,'compared':checked}
        if v.head.body!=w.head.body:
            return {'status':'source-row','coordinate':v.head.lo,'compared':checked}
    require(checked==count,'different complete source count')
    return {'status':'valid','compared':checked}
