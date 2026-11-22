"""Recheck raw-only historical windows with the registered persistent mapper and no computation receipt."""

from bisect import bisect_left
from collections import defaultdict

from check_ct_certified_service import policy
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory
import shared_window_genesis as transport
import shared_window_genesis_head as signed
from vindex_history import digest,uint


def sizes(requests):
    pins={}
    need=0
    for n,h,k,lo,hi,last in requests:
        require(uint(n) and digest(h) and pins.setdefault(n,h)==h and type(k) is bytes and
                uint(lo) and uint(hi) and lo<=hi<=n and type(last) is bool,"invalid signed raw-only query")
        if lo<hi:
            need=max(need,hi)
    return pins,max(pins,default=0),need


def material(trust,link,tree,records,notes,requests):
    pins,top,need=sizes(requests)
    partial=tree.at(need)
    signed_head=signed.prove(trust.origin,link,tree,top,notes,digest_only=need!=top)
    extra=[]
    if top!=need:
        cut=tree.at(top)
        def supply(a,w):
            value=cut.subroot(a,w)
            extra.append(value)
            return value
        got,_=signed.roots_and_cover(partial,sorted({need,*pins}),supply,pins)
        require(got[need]==partial.root and all(got[i]==h for i,h in pins.items()),"inconsistent signed raw windows")
    return [signed_head,b''.join(extra)],records[:need]


def answers(raw,labels,requests):
    hits=defaultdict(list)
    for i,names in enumerate(labels):
        for key in set(names):
            hits[key].append(i)
    result=[]
    for _,_,k,lo,hi,last in requests:
        v=hits[k]
        a,b=bisect_left(v,lo),bisect_left(v,hi)
        result.append(tuple((i,raw[i]) for i in v[max(a,b-1) if last else a:b]))
    return tuple(result)


def check_material(trust,reader,wasm,notes,requests,evidence,raw):
    pins,top,need=sizes(requests)
    require(len(raw)==need and type(evidence) is list and len(evidence)==2,"missing original replay records")
    tree=Directory(TreeHash,True)
    for row in raw:
        require(type(row) is bytes,"invalid original body")
        tree.append_leaf(TreeHash.leaf(row))
    if need==top:
        require(evidence[1]==b"","unneeded raw suffix")
        signed.read(trust.origin,tree.at(need),evidence[0],notes)
        require(all(tree.at(i).root==h for i,h in pins.items()),"incorrect earlier raw input")
    else:
        signed.read_digest(trust.origin,top,pins[top],evidence[0],notes)
        pieces=Reader(evidence[1])
        linked,_=signed.roots_and_cover(tree.at(need),sorted({need,*pins}),lambda a,w:pieces.take(32),pins)
        require(linked[need]==tree.at(need).root and all(linked[i]==h for i,h in pins.items()),"incorrect later raw pin")
        pieces.done()
    names=[]
    with policy(reader,wasm,trust.policy) as run:
        for i in range(0,len(raw),256):
            names.extend(run(raw[i:i+256]))
    return answers(raw,names,requests)


def read(trust,reader,wasm,notes,requests,packet):
    _,_,need=sizes(requests)
    evidence,raw,module=transport.unpack(packet,need)
    require(module is None,"wrong installed-policy replay profile")
    return check_material(trust,reader,wasm,notes,requests,evidence,raw)
