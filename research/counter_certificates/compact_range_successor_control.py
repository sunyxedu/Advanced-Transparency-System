"""Identical tuple/body transport for fixed native multirange shapes and one-point prefix ranks."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from pascal_range_index import Layout,parameters,split_count
from rank_page_cover import split_size
import shared_window_codec as codec
import single_successor_index as chain
from single_successor_source import ROOT,stage
from snapshot_hash_archive import occurrence
from weighted_group_dictionary import branch


def directions(lo,n,mode,f):
    if mode=='rfc':return split_size(n),None,None
    a,b=f;m=split_count(a,b,n)
    return m,(a-1,b),(a,b-1)


def native_extra(layout,lo,hi):
    return b''.join(node[2] for node in layout.cut(range(lo,hi)) if type(node) is list and node[0]==0)


def read(mode,n,expected,lo,hi,data):
    _,keys,bodies,extra=data
    require(0<=lo<hi<=n and len(keys)==hi-lo,'wrong public rank interval')
    ids=[(int.from_bytes(k,'big'),p) for k,p in keys]
    require(all(len(k)==32 for k,p in keys) and all(a<b for a,b in zip(ids,ids[1:])),'wrong original tuple order')
    ps=sorted({p for _,p in ids})
    require(len(bodies)==len(ps),'incomplete raw table')
    raw=dict(zip(ps,bodies,strict=True));plain=[(k,p,raw[p]) for k,p in ids]
    if mode.startswith(('global','optimal')):
        optimized=mode.startswith('optimal')
        limit=1 if mode.endswith('-free') else n if mode.endswith('-all') else 0
        start=32 if lo else 0
        tag=(b'SCopt002' if limit else b'SCopt001') if optimized else (b'SCrank02' if limit else b'SCrank01')
        proof=[tag,extra[:start],keys,bodies,extra[start:]]+([limit] if limit else [])
        return chain.read_rank(n,expected,lo,hi,proof,optimized=optimized)
    h={p:TreeHash.leaf(v) for p,v in raw.items()}
    r=Reader(extra)
    def node(first,width,limits):
        if first>=hi or first+width<=lo:return r.take(32)
        if width==1:
            k,p=ids[first-lo]
            return occurrence(k,p,h[p])
        m,a,b=directions(first,width,mode,limits)
        return branch(m,node(first,m,a),width-m,node(first+m,width-m,b))
    root=node(0,n,parameters(n) if mode=='pascal' else None);r.done()
    require(root==expected,'different authenticated rank root')
    return tuple(plain)


def run(case,n):
    s,a,_,_,_,_=stage(case,n,'global')
    layouts={k:Layout(a.rows,k) for k in ('pascal','rfc')}
    ends={k:x.worst_interval()[1:] for k,x in layouts.items()}
    ends['single-at-chain-maximum']=(1,2)
    ends['middle-two']=(len(a.rows)//2-1,len(a.rows)//2+1)
    ends['all']=(0,len(a.rows))
    out={}
    for label,(lo,hi) in ends.items():
        rolling=a.rank_proof(lo,hi,s.raw)
        _,seed,rows,bodies,path=rolling
        truth=tuple((k,p,s.raw[p]) for k,p,_ in a.rows[lo:hi])
        result={}
        for mode in ('global','global-free','global-all','optimal-free','optimal-all','pascal','rfc'):
            if mode.startswith(('global','optimal')):
                limit=1 if mode.endswith('-free') else len(a.rows) if mode.endswith('-all') else 0
                optimized=mode.startswith('optimal')
                r=a.rank_proof(lo,hi,s.raw,omit=limit,optimized=optimized)
                root=a.optimized[0] if optimized else a.global_tree.root();extra=seed+r[4]
            else:root=layouts[mode].digest;extra=native_extra(layouts[mode],lo,hi)
            pkt=[b'SCfair01',rows,bodies,extra]
            wire=codec.encode(pkt)[0]
            assert read(mode,len(a.rows),root,lo,hi,codec.decode(wire))==truth
            result[mode]=dict(bytes=len(wire),uncompressed_auxiliary_digest_bytes=len(extra),
                              sha256=sha256(wire).hexdigest())
        out[label]=dict(interval=[lo,hi],outcomes=hi-lo,receivers=result)
    p=ROOT/(case+str(n))/'same-rank-wire.json'
    p.write_text(json.dumps(out,indent=2)+'\n')
    print(case,n,{k:{m:(z['bytes'],z['uncompressed_auxiliary_digest_bytes']//32) for m,z in v['receivers'].items()}for k,v in out.items()})


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
