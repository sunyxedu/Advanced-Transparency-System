"""Expand public raw and application preimages for earlier licensed readers without changing their original signature checks."""

from base64 import b64encode
from copy import deepcopy
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash
from ct_public_prefix import LOGS
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size
import request_issuance_delta as delta
from rfc_catalog_query import consistency_path
from shared_window_genesis_head import public_roots
from shared_window_inputs import common_cells


def original_link(origin,end,root,signal,go):
    head,proof=signal;size,pins=public_roots(origin,head,go)
    require(end>0 and end<=size and pins.setdefault(end,root)==root,'different original endpoint')
    r=Reader(proof);cells={}
    for a,w in common_cells(sorted(pins)):
        cells[a,w]=pins[w] if a==0 and w in pins else r.take(32)
    r.done()
    def get(a,w):
        if (a,w) not in cells:
            require(w>1,'missing original source cell');k=split_size(w)
            cells[a,w]=TreeHash.join(get(a,k),get(a+k,w-k))
        return cells[a,w]
    require(all(get(0,w)==v for w,v in pins.items()),'unrelated original published digests')
    def path(a,b):return list(consistency_path(SimpleNamespace(n=b,subroot=get),a))
    if origin in LOGS:
        observed=dict(tree_size=head[0],timestamp=head[1],sha256_root_hash=b64encode(head[2]).decode(),
                      tree_head_signature=b64encode(head[3]).decode())
        bootstrap=LOGS[origin].size
        if bootstrap<size:
            require(end<=bootstrap,'original seven-field bridge requires a sample before the fixed bootstrap')
            p0,p1=path(end,bootstrap),path(bootstrap,size)
        else:p0,p1=[],[]
    else:observed=head;p0,p1=[],[]
    return [observed,end,root,[],path(end,size),p0,p1]


def convert(message,q,signal,*,encode,origin=None,go=None):
    tag,cert,_prev,body=message;body=deepcopy(body)
    require(tag in (b'SCshare1',b'AVcold01',b'AVdirect'),'unsupported genuine alternate proof family')
    _,aux=delta.retained_fields(q);e=max(aux);end=max(v[1] for v in q)
    latest={r[2] for r in q if r[1]==end};require(len(latest)==1,'different original signed-connection target')
    p=body[3] if tag==b'SCshare1' else body[1]
    require(p[0] in (b'SCshare1',b'AVserve1'),'unexpected historical layout')
    p[1]=delta.transform(p[1],{e,*[v[0] for v in q]},e,q,encode=encode)
    if encode:return [tag,cert,signal,body]
    return [tag,cert,caps.encode(original_link(origin,end,latest.pop(),signal,go)),body]
