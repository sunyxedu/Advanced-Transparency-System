"""Open genuinely catalogued prior BH snapshots before deriving the entire historical rolling rank root."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint,verified_journal
from compact_manifest_projection import natural
import flat_sorted_source as flat
from monotone_graph import Reader
from packed_digit_runs import require
from rfc_catalog_query import verify_inclusion
from rank_page_cover import split_size
from shared_issuance_cover import verify_with_clocks
from shared_window_service import release
import single_successor_index as chain
import single_successor_source as src
from snapshot_hash_archive import Archive,occurrence
from weighted_group_dictionary import branch


def opening(archive,epoch):
    s=archive.snapshot(epoch);ops=[];rows=[]
    def page(i):
        x=s.page(i)
        def inner(a,n):
            if n==0:return
            if n==1:
                v=x.slots[a]
                if x.level:page(v)
                else:
                    k,p=v;rows.append((k,p,archive.raw_hashes[p]));ops.append(0)
            else:
                m=split_size(n);inner(a,m);inner(a+m,n-m);ops.append(1)
        inner(0,len(x.slots))
    page(s.head.page)
    bits=bytearray((len(ops)+7)//8)
    for i,o in enumerate(ops):bits[i//8]|=o<<(7-i%8)
    grouped={}
    for k,p,h in rows:grouped.setdefault(k,[]).append((p,h))
    wire=bytearray(bits)+varint(len(grouped));seen=set()
    for k,values in grouped.items():
        wire.extend(k.to_bytes(32,'big')+varint(len(values)));before=0
        for p,h in values:
            wire.extend(varint(p-before));before=p+1
            if p not in seen:wire.extend(h);seen.add(p)
    return bytes(wire)


def recover(cut,data):
    n=cut.count;r=Reader(data)
    length=max(0,2*n-1);ops=r.take((length+7)//8)
    require(not length%8 or not ops[-1]&((1<<(8-length%8))-1),'bad native source shape tail')
    d=natural(r);require(d<=n,'excess disclosed key rows')
    keys=[];rows=[];leaves=[];known={}
    for _ in range(d):
        k=r.number(32);require(not keys or keys[-1]<k,'reordered native key');keys.append(k)
        amount=natural(r);require(0<amount<=n-len(rows),'incorrect key extent')
        before=0
        for _ in range(amount):
            p=before+natural(r);before=p+1
            require(p<cut.size,'tuple exceeds historical native cutoff')
            if p not in known:known[p]=r.take(32)
            rows.append((k,p,known[p]));leaves.append(occurrence(*rows[-1]))
    r.done();require(len(leaves)==n,'missing historical coordinate')
    stack=[];at=0
    for j in range(length):
        if ops[j//8]&(128>>(j%8)):
            require(len(stack)>=2,'invalid original B+ joins')
            b,y=stack.pop();a,x=stack.pop();stack.append((a+b,branch(a,x,b,y)))
        else:
            require(at<n,'unexpected historical leaf')
            stack.append((1,leaves[at]));at+=1
    require((stack==[(n,cut.digest)] if n else not stack and cut.digest==TreeHash.empty),
            'different historical sorted source preimage')
    return chain.Index(rows)


def run(case,n):
    s,_,_,parent,image,bh=src.stage(case,n,'global')
    archive=Archive();material=flat.Material(s,archive)
    output=src.ROOT/(case+str(n))/'old-cuts';output.mkdir(parents=True,exist_ok=True)
    info=[]
    for kind in ('ordinary','grouped'):
        prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
        origin=flat.cold(kind,s.trust,image,parent,s.images[kind],prior,s.signature,s.host,s.notes)
        for e,old in enumerate(material.cuts):
            original=s.catalogues[kind].prove([e])
            views,clock=verify_with_clocks(origin.native,[e],original)
            size,h,_=release(kind,views[e])
            wire,path=material.opening(e)
            c=flat.read_cut(origin,wire,path)
            assert (e,size,h,clock[e])==(c.epoch,c.size,c.raw,c.chain)
            data=opening(archive,e)
            a=recover(c,data)
            assert len(a.rows)==c.count
            if c.count:
                lo,hi=max(0,c.count//2-1),min(c.count,c.count//2+1)
                # For a one-shot client that opened everything above, point evidence is redundant.
                # Separately verify the stored public rank root works if reused alone.
                p=a.rank_proof(lo,hi,s.raw,omit=c.count,optimized=True)
                got=chain.read_rank(c.count,a.optimized[0],lo,hi,p,size,optimized=True)
                for k,i,v in got:assert a.raw[i]==TreeHash.leaf(v)
                newer=a.global_tree.root()
                if e<len(material.cuts)-1:
                    try:chain.read_rank(c.count,bytes(32),lo,hi,p,size,optimized=True)
                    except ValueError:pass
                    else:raise AssertionError('wrong old rank root accepted')
            info.append(dict(role=kind,epoch=e,size=size,occurrences=c.count,global_root=a.global_tree.root().hex(),
                per_key_root=a.occ.root().hex(),terminal_root=a.term.root().hex(),optimal_root=a.optimized[0].hex(),
                raw_original_root=c.raw.hex(),all_public_occurrence_inputs=len(data),old_BH_cut=wire.hex(),
                old_BH_path_bytes=32*len(path),native_cut_opening=len(original),rows_sha256=sha256(data).hexdigest()))
            if kind=='ordinary':(output/str(e)).write_bytes(data)
    (output/'verified.json').write_text(json.dumps(info,indent=2)+'\n')
    print(case,n,[(v['size'],v['all_public_occurrence_inputs']) for v in info if v['role']=='ordinary'])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
