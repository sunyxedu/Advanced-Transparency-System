"""One original BI multipath opens only the listed histories; their native typed group sequence authenticates completeness."""

from bisect import bisect_left,bisect_right
from hashlib import sha256
from io import BytesIO
from itertools import product
from math import prod

from carry_group_payload import _geometry,forced
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes,varint
from dual_issuer_views import prove_views,verify_views
import joint_binary_map as joint
from native_incidence_windows import _groups
from native_reorder_tape import natural,take
import nested_postings as np
import nested_terminal as terminal
from original_anchor_stock_batch import consistency_terms
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import consistency_path
from scaled_go_rank_control import directory,restore
from flat_sorted_source import opened_group


def public_rows(q):
    out={}
    for e,k,n,raw,bi,bg,pin,old,lo,hi,last in q:
        require(key_bytes(k) and type(e) is int and type(n) is int and 0<=e<=n<1<<64 and type(last) is bool and
                all(type(v) is int for v in (pin,lo,hi)) and 0<=lo<=hi<=pin<=n and
                all(type(v) is bytes and len(v)==32 for v in (raw,bi,bg,old)),'incorrect original historical query')
        row=e,n,raw,bi,bg;require(out.setdefault(e,row)==row,'conflicting original public view')
    require(out,'missing original data request');return out


def raw_pins(q,private,original=None):
    seen={};known={};proofs=[];r=iter(private) if original is None else None
    for e,k,n,raw,bi,bg,pin,old,lo,hi,last in q:
        require(known.setdefault((0,n),raw)==raw and known.setdefault((0,pin),old)==old,'inconsistent original RFC roots')
        if pin==n:continue
        item=pin,n
        if item in seen:continue
        if original is None:
            blob=next(r,None);require(type(blob) is bytes and len(blob)%32==0,'missing original consistency proof')
            path=[blob[i:i+32] for i in range(0,len(blob),32)]
        else:path=consistency_path(original.at(n),pin);proofs.append(b''.join(path))
        consistency_terms(known,pin,n,old,raw,path);seen[item]=True
    if r is not None:require(next(r,None) is None,'unneeded original consistency evidence')
    return known,proofs


class PositionSet:
    def __init__(self,groups):
        self.parts=[p for p,_ in groups];self.last=[p[-1] for p in self.parts]

    def window(self,lo,hi,latest):
        if lo>=hi:return ()
        start=bisect_left(self.last,lo);stop=bisect_left(self.last,hi)
        if latest:
            for j in range(min(stop,len(self.parts)-1),start-1,-1):
                p=self.parts[j];i=bisect_left(p,hi)
                if i and p[i-1]>=lo:return (p[i-1],)
            return ()
        out=[]
        for p in self.parts[start:stop+1]:out.extend(p[bisect_left(p,lo):bisect_left(p,hi)])
        return tuple(out)


def shape_data(material,keys,n,wire=None):
    fields=bytearray();reader=BytesIO(wire) if wire is not None else None
    def number(x):
        if reader is None:fields.extend(varint(x));return x
        return natural(reader)
    grouped={};values={}
    for k in keys:
        nodes=(material.get(k,()) if reader is None else ());count=number(len(nodes))
        require(count<=n,'too many original key groups');groups=[];end=-1
        for j in range(count):
            node=nodes[j] if reader is None else None;ref=node.ref if node else None
            first=end+1+number(ref.first-end-1 if ref else 0);size=number(ref.count-1 if ref else 0)+1
            slack=number(ref.last-ref.first+1-ref.count if ref else 0) if size>1 else 0
            end=first+size-1+slack;require(end<n,'original group outside cover')
            actual=tuple(p for p,_ in opened_group(node)) if node and not forced(first,end,size) else None
            pos=_geometry(first,end,size,fields if reader is None else None,reader,actual)
            groups.append((pos,node))
        grouped[k]=groups;values[k]=PositionSet(groups)
    if reader is not None:require(not reader.read(1),'extra native group geometry')
    return bytes(fields),grouped,values


def outputs(q,positions):
    result=[]
    for e,k,n,raw,bi,bg,pin,old,lo,hi,last in q:
        result.append(positions[k].window(lo,hi,last))
    return result,sorted({p for row in result for p in row})


def native_heads(grouped,raw_hashes,targets,proof=None):
    data=bytearray();reader=BytesIO(proof) if proof is not None else None;groups=[(k,P,node) for k,g in grouped.items() for P,node in g]
    options={p:[] for p in targets};available=sorted(raw_hashes);ranks={}
    for i,(k,P,node) in enumerate(groups):
        local=[]
        for v in available[bisect_left(available,P[0]):bisect_right(available,P[-1])]:
            at=bisect_left(P,v)
            if at<len(P) and P[at]==v:
                local.append(at)
                if v in options:options[v].append(i)
        ranks[id(P)]=tuple(local)
    require(all(options.values()),'uncovered original body');required=[set() for _ in groups];free=[]
    for p,which in sorted(options.items()):
        if len(which)==1:required[which[0]].add(p)
        else:free.append((p,which))
    def mark(P,needed,at,n):
        available_ranks=ranks[id(P)]
        if bisect_left(available_ranks,at+n)-bisect_left(available_ranks,at)==n:return 0
        j=bisect_left(needed,P[at])
        if forced(P[at],P[at+n-1],n) and (j==len(needed) or needed[j]>P[at+n-1]):return 1
        return 2
    def count(P,needed,at,n):
        mode=mark(P,needed,at,n)
        if mode<2:return mode
        z=split_size(n);return count(P,needed,at,z)+count(P,needed,at+z,n-z)
    choices=prod(len(q) for _,q in free);best=None;plan=None
    combinations=product(*(w for _,w in free)) if choices<=128 else (tuple(w[0] for _,w in free),)
    for selected in combinations:
        want=[v.copy() for v in required]
        for (p,_),i in zip(free,selected):want[i].add(p)
        want=[sorted(v) for v in want]
        cost=sum(count(P,want[i],0,len(P)) for i,(k,P,node) in enumerate(groups))
        if best is None or cost<best:best=cost;plan=want
    def compute(P,needed,at,n,node):
        f=P[at];l=P[at+n-1];mode=mark(P,needed,at,n)
        if mode==1:
            if reader is None:h=node.ref.root;data.extend(h)
            else:h=take(reader,32)
            return np.Ref(f,l,n,h)
        if n==1:return np.atom(f,raw_hashes[f])
        z=split_size(n);a,b=node.children if node else (None,None)
        return np.join(compute(P,needed,at,z,a),compute(P,needed,at+z,n-z,b))
    items={k:terminal.Frontier() for k in grouped}
    for i,(k,P,node) in enumerate(groups):
        recovered=compute(P,plan[i],0,len(P),node);items[k].append_leaf(recovered)
        if node is not None:require(recovered==node.ref,'different actual native group reference')
    if reader is not None:require(not reader.read(1) and reader.tell()==32*best,'incorrect declared native word count')
    else:require(len(data)==32*best,'wrong encoded group witness count')
    return bytes(data),[f.root for f in items.values()],dict(semantic_groups=len(groups),native_words=best,owner_choices=choices)


def produce(source,requests,public_tree):
    stated=public_rows(requests);epoch=max(stated);n=stated[epoch][1]
    keys=sorted({q[1] for q in requests});routes=[route(k) for k in keys]
    require(len(routes)==len(set(routes)),'ambiguous original route');ids=sorted(routes)
    cut=joint.old_cut(source.ordinary.native[epoch],ids,0,len(ids));path=directory(cut,{v:i for i,v in enumerate(routes)})
    material={k:tuple(_groups(source,'grouped',r,n)) for k,r in zip(keys,routes)}
    geometry,groups,positions=shape_data(material,keys,n);results,U=outputs(requests,positions)
    known,bridges=raw_pins(requests,None,source.tree);records=[source.raw[p] for p in U]
    leaves={a:h for (a,z),h in known.items() if z==1};unbound=set(U)-leaves.keys()
    for p,v in zip(U,records):require(leaves.setdefault(p,TreeHash.leaf(v))==TreeHash.leaf(v),'incorrect held raw leaf')
    payload,items,info=native_heads(groups,leaves,unbound)
    restore(path,routes,items,stated[epoch][3])
    extra=dict(**info,geometry_bytes=len(geometry),covered_original_end=n,keys=len(keys),distinct_raw=len(U),
        full_original_manifests=0,all_public_view_bytes=len(prove_views(public_tree,stated)))
    return [prove_views(public_tree,stated),bridges,path,geometry,records,payload],extra


def read_fields(cert,requests,packet):
    stated=public_rows(requests);verify_views(cert,stated.values(),packet[0])
    return read_native_fields(requests,packet[1:])


def read_native_fields(requests,packet):
    """Only after independently verifying *all* public original issuance rows against the pair of native issuers."""
    stated=public_rows(requests);bridges,path,geometry,records,proof=packet
    epoch=max(stated);raw=stated[epoch];keys=sorted({q[1] for q in requests})
    known,_=raw_pins(requests,bridges);_,groups,positions=shape_data(None,keys,raw[1],geometry);results,U=outputs(requests,positions)
    require(len(records)==len(U) and all(type(v) is bytes for v in records),'incorrect returned body extent')
    out=dict(zip(U,records));leaves={a:h for (a,z),h in known.items() if z==1};unbound=set(U)-leaves.keys()
    for p,v in out.items():require(leaves.setdefault(p,TreeHash.leaf(v))==TreeHash.leaf(v),'original raw leaf disagreement')
    _,items,_=native_heads(groups,leaves,unbound,proof)
    restore(path,[route(k) for k in keys],items,raw[3])
    return tuple(tuple((p,out[p]) for p in row) for row in results)
