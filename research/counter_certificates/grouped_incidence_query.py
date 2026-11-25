"""Complete key/range/absence under one cumulative AVL root using the original POST boundary rules."""

from bisect import bisect_left
from hashlib import sha256

from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from grouped_incidence_avl import GENESIS
from incidence_directory import hashes,key_id
from incidence_merkle import EMPTY,digest,interval_cut,is_hash,word
from packed_digit_runs import require
from vindex_cold_public import decode_increasing,encode_increasing


def question(pin,raw_size,key,lo,hi,last):
    require(type(raw_size) is int and pin.through<=raw_size<1<<64 and type(lo) is int and type(hi) is int
            and 0<=lo<=hi<=raw_size and type(last) is bool,"bad protected raw query")
    return key_id(key)


def posting_proof(row,positions,lo,hi,last):
    b=bisect_left(positions,hi,0,row.n)
    a=b if last else bisect_left(positions,lo,0,b)
    if last:
        selected=positions[b-1:b] if b and positions[b-1]>=lo else []
        lower=b-len(selected)
    else:
        selected=positions[a:b];lower=a
    first,end=max(0,a-1),min(row.n,b+1)
    _,values,hidden=interval_cut(row.post,row.n,first,end)
    guards=[]
    if first<lower: guards.append(values[0])
    if b<end: guards.append(values[-1])
    return [a,encode_increasing(selected),guards,b"".join(hidden)],selected


def posting_check(n,through,lo,hi,last,proof,records):
    a,tape,guards,siblings=proof
    require(type(a) is int and 0<=a<=n and type(tape) is bytes and all(type(v) is bytes for v in records),
            "wrong disclosed posting slice")
    ps=decode_increasing(tape)
    require(len(records)==len(ps) and all(lo<=p<hi for p in ps) and (not last or len(ps)<=1),
            "incomplete or unordered raw window")
    b=a if last else a+len(ps)
    require(b<=n and (not last or not ps or a>0),"impossible POST ranks")
    start,end=max(0,a-1),min(n,b+1)
    before=bool(a) and (not last or not ps)
    require(len(guards)==before+int(b<n),"wrong boundary count")
    values=list(zip(ps,[TreeHash.leaf(x) for x in records],strict=True))
    if before:
        p,h=guards[0]
        require(type(p) is int and 0<=p<lo and is_hash(h),"bad preceding authentic occurrence")
        values.insert(0,(p,h))
    if b<n:
        p,h=guards[-1]
        require(type(p) is int and hi<=p<through and is_hash(h),"bad following authentic occurrence")
        values.append((p,h))
    require(len(values)==end-start and all(a[0]<b[0] for a,b in zip(values,values[1:])),
            "incorrect native returned interval")
    root,_,_=interval_cut(None,n,start,end,values,hashes(siblings))
    return digest(root),ps


def serve(pin,tree,positions,t,key,lo,hi,*,latest=False):
    k=question(pin,t,key,lo,hi,latest)
    if lo==hi or tree is None: return b"",[],0
    separators=[];heights=bytearray();words=bytearray();v=tree
    while v.h>1:
        left=key<v.name
        other=v.right if left else v.left
        separators.append(v.name if v.name!=key else b"")
        heights.append(other.h);words.extend(other.cached)
        v=v.left if left else v.right
    if v.name!=key:
        result=[b"GAvMiss1",key_id(v.name),v.n,v.post.digest]
        ps=[]
    else:
        proof,ps=posting_proof(v,positions.for_row(v) if hasattr(positions,"for_row") else positions[key],lo,hi,latest)
        result=[b"GAvHit01",v.n,proof]
    return encode([separators,bytes(heights),bytes(words),result]),ps,len(heights)+1


def read(pin,t,key,lo,hi,wire,records,*,latest=False):
    k=question(pin,t,key,lo,hi,latest)
    if lo==hi or pin==GENESIS:
        require(not wire and not records,"unnecessary empty query evidence")
        return []
    pivots,heights,tape,result=decode(wire)
    sides=hashes(tape)
    require(type(pivots) is list and type(heights) is bytes and len(pivots)==len(heights)==len(sides)
            and all(0<h<128 for h in heights),"incomplete search path")
    pivots=[p or key for p in pivots]
    directions=[key<p for p in pivots]
    if result[0]==b"GAvMiss1":
        _,kid,n,post=result
        require(not records and is_hash(kid) and kid!=k and is_hash(post),"not an absent-key terminal")
        ps=[]
    else:
        tag,n,proof=result
        require(tag==b"GAvHit01","unknown native point opening")
        kid=k
        post,ps=posting_check(n,pin.through,lo,hi,latest,proof,records)
    require(type(n) is int and 0<n<=pin.occurrences,"bad old key occurrence count")
    h=1; value=sha256(b"GrpAvRow"+kid+word(n)+post).digest()
    for pivot,left,peer,other in reversed(list(zip(pivots,directions,heights,sides,strict=True))):
        require(abs(h-peer)<=1,"impossible AVL lookup heights")
        a,b=(value,other) if left else (other,value)
        dims=bytes((h,peer) if left else (peer,h))
        value=sha256(b"GrpAvB01"+key_id(pivot)+dims+a+b).digest()
        h=max(h,peer)+1
    require(h==pin.height and value==pin.root,"incorrect historical lookup or raw posting")
    return list(zip(ps,records,strict=True))
