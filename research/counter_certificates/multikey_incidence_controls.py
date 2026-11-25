"""Match receipt, raw output, RFC and POST costs when comparing repeated versus shared directory paths."""

from collections import Counter
from hashlib import sha256

from carry_splice_reader import unpack
from check_carry_splice_source import compress
from external_prefix_caps import decode,encode
import grouped_incidence_neighbor_query as grouped
import grouped_incidence_codec as grouped_codec
import incidence_query as packed
import incidence_query_codec as packed_codec
from incidence_directory import key_id
import multikey_incidence_directory as joint
from multikey_incidence_merkle import active,read_posts
from packed_digit_runs import require
from vindex_cold_public import decode_increasing
from vindex_history import verify_raw_records


def separated(db,scheme,snap,t,qs,shared_post):
    names=active(qs);parts=[];work=Counter()
    for k in names:
        q=[(k,0,1,False)]
        if scheme=="ordered": w,_,_,cost=joint.grouped_write(db,*snap,t,q,skip=True)
        else: w,_,_,cost=joint.bank_write(db,snap,t,q,skip=True)
        parts.append(decode(w)[:-1]);work.update(cost)
    return encode([b"IDparts1",parts,shared_post]),dict(work)


def _counts(proof,k,scheme):
    if scheme!="ordered":
        status=proof[1][0]
        return status[1] if status is not None else None
    def node(v):
        if v is None or len(v)==2:return None
        if v[0]==0:
            require(v[1]==0,"bad singleton label")
            return v[2]
        if v[0]==1:return None
        a,b=node(v[1]),node(v[2])
        require(a is None or b is None,"duplicate singleton")
        return a if a is not None else b
    return node(proof[1])


def separate_read(scheme,pin,t,qs,wire,bodies):
    tag,parts,post=decode(wire);names=active(qs)
    require(tag==b"IDparts1" and len(parts)==len(names),"wrong separate native paths")
    counts={}
    for k,part in zip(names,parts,strict=True):
        n=_counts(part,k,scheme)
        if n is not None:counts[k]=n
    roots,answers,used=read_posts(qs,counts,t,post,bodies)
    for k,part in zip(names,parts,strict=True):
        dummy=[(k,0,1,False)];exist={k:roots[k]} if k in roots else {}
        ext=encode([*part,None])
        if scheme=="ordered":joint._grouped_read(pin,t,dummy,ext,[],post_result=(exist,[],[]))
        else:joint._bank_read(pin,scheme,t,dummy,ext,[],post_result=(exist,[],[]))
    return answers,used


def individual(db,scheme,snap,t,qs):
    alternatives=[[],[],[]]
    for k,lo,hi,last in qs:
        if scheme=="ordered":
            pin,root=snap
            w,ps,_=grouped.serve(pin,root,db,t,k,lo,hi,latest=last)
            choices=[w]+([grouped_codec.pack(pin,lo,hi,last,w)] if w else [])
        else:
            loc=db.request(k);pin=snap.pin
            w,ps=packed.serve(loc,snap,t,k,lo,hi,latest=last)
            choices=[v for _,v in packed_codec.alternatives(loc,snap,k,lo,hi,last,w)] if w else [w]
        for out,which in zip(alternatives,(choices[0],choices[-1],min(choices,key=len)),strict=True):
            out.append([len(ps),which])
    return [encode([b"IPeach01",v]) for v in alternatives]


def individual_read(scheme,pin,t,qs,wire,bodies):
    tag,parts=decode(wire);require(tag==b"IPeach01" and len(parts)==len(qs),"wrong per-window proofs")
    ps=[]
    for (k,lo,hi,last),(size,w) in zip(qs,parts,strict=True):
        if not w or not size:
            ps.append([]);continue
        if scheme=="ordered":
            raw=grouped_codec.expand(pin,lo,hi,last,w,size) if w[:4]==grouped_codec.HIT else w
            fields=decode(raw)
            require(fields[0]==b"GAvNxHit","positive original output lacks its row")
            ps.append(decode_increasing(fields[-1][1]))
        else:
            fields=(packed_codec.expand(pin,scheme,lo,hi,last,w,size) if w[:4]==packed_codec.PRESENT else decode(w))
            require(fields[0]==b"IncRead1","positive packed output lacks its row")
            ps.append(decode_increasing(fields[9]))
        require(len(ps[-1])==size,"wrong single result cardinality")
    used=sorted({p for row in ps for p in row})
    require(len(bodies)==len(used),"wrong shared original bodies")
    raw=dict(zip(used,bodies,strict=True));out=[]
    for (k,lo,hi,last),(n,w),hit in zip(qs,parts,ps,strict=True):
        require(n==len(hit),"bad local body count")
        records=[raw[p] for p in hit]
        vals=(grouped.read(pin,t,k,lo,hi,w,records,latest=last) if scheme=="ordered"
              else packed.read(pin,scheme,t,k,lo,hi,w,records,latest=last))
        out.append([list(v) for v in vals])
    return out,used


def check(scheme,pin,t,raw_root,qs,wire):
    tag,proof,bodies,sides=unpack(wire)
    if tag==b"joint":
        answers,used=(joint.grouped_read(pin,t,qs,proof,bodies) if scheme=="ordered"
                      else joint.bank_read(pin,scheme,t,qs,proof,bodies))
    elif tag==b"samepost":answers,used=separate_read(scheme,pin,t,qs,proof,bodies)
    else:
        require(tag==b"individual","unknown request mode")
        answers,used=individual_read(scheme,pin,t,qs,proof,bodies)
    if used:
        require(type(sides)is bytes and len(sides)%32==0,"invalid original RFC multiproof")
        verify_raw_records(t,raw_root,tuple(used),tuple(bodies),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
    else:require(not sides,"extra original RFC data")
    return answers
