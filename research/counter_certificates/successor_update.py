"""Verify a causal successor-index transition from historical vector roots and complete certified source groups."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass

from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from flat_sorted_source import opened_group
from monotone_graph import Reader
import nested_postings as hist
import ordered_positions as ordered
from packed_digit_runs import require
from rank_bulk_codec import subset
from rank_page_cover import split_size
import rfc_source_batch as rfc
from single_successor_index import K0,encoded_key,key_field,key_step,successor,terminal
from vindex_history import digest,uint


@dataclass(frozen=True)
class State:
    epoch:int
    size:int
    raw:bytes
    chain:bytes
    count:int
    keys:int
    occurrences:bytes
    heads:bytes


def genesis(initial):
    return State(0,0,TreeHash.empty,initial,0,0,TreeHash.empty,terminal(None,None,0,K0))


def coordinates(nodes):
    out=bytearray();hashes={}
    for _,node in nodes:
        ps=[]
        for p,h in opened_group(node):
            require(hashes.setdefault(p,h)==h,'different original leaf at one coordinate');ps.append(p)
        a,b,c=node.ref.first,node.ref.last,node.ref.count
        if c>2 and c<b-a+1:
            codec,_=subset(a,b,c)
            out.extend(ordered.encode(a+1,b,ps[1:-1]) if codec is None else codec.encode([p-a-1 for p in ps[1:-1]]))
    return bytes(out),b''.join(hashes[p] for p in sorted(hashes))


def events(rows,wire,raw):
    r=Reader(wire);inputs=[]
    for k,g in rows:
        a,b,n=g.first,g.last,g.count
        if n==b-a+1:ps=range(a,b+1)
        elif n==2:ps=(a,b)
        else:
            codec,count=subset(a,b,n);bits=r.take(count)
            inner=ordered.decode(a+1,b,n-2,bits) if codec is None else [a+1+j for j in codec.read(Reader(bits))]
            ps=(a,*inner,b)
        inputs.append((k,ps,g))
    r.done()
    positions=sorted({p for _,ps,_ in inputs for p in ps})
    require(type(raw) is bytes and len(raw)==32*len(positions),'wrong original RFC hash table')
    hs={p:raw[j*32:j*32+32] for j,p in enumerate(positions)}
    out=[]
    for k,ps,g in inputs:
        group=hist.Group()
        for pos in ps:
            group.append(hist.Node.single(pos,hs[pos]));out.append((k,pos,hs[pos]))
        require(group.root().ref==g,'omitted or changed original semantic occurrence')
    return sorted(out,key=lambda x:(x[1],x[0]))


def _pieces(n,indices):
    def sub(a,w,lo,hi):
        if lo==hi:return [(a,w,False)]
        if w==1:return [(a,w,True)]
        m=w//2;j=bisect_left(indices,a+m,lo,hi)
        return sub(a,m,lo,j)+sub(a+m,m,j,hi)
    result=[];a=lo=0
    for h in reversed(range(n.bit_length())):
        w=1<<h
        if w&n:
            hi=bisect_left(indices,a+w,lo)
            result.extend(sub(a,w,lo,hi));a+=w;lo=hi
    return result


def patch(vector,indices,append):
    if not indices and not append:return b''
    if vector.n and not indices and vector.n&(vector.n-1)==0:return b''
    return b''.join(vector.layers[w.bit_length()-1][a//w] for a,w,t in _pieces(vector.n,sorted(indices)) if not t)


def transition(n,root,old,new,appended,proof):
    require(old.keys()==new.keys() and all(uint(i) and i<n for i in old),'incompatible changed old slots')
    if not old and not appended:
        require(proof==b'','unneeded unchanged-vector opening');return root
    r=Reader(proof);a=[];b=[]
    single=n>0 and not old and n&(n-1)==0
    for start,w,t in _pieces(n,sorted(old)):
        if t:x,y=old[start],new[start]
        else:x=y=root if single else r.take(32)
        rfc.push_aligned(a,w,x);rfc.push_aligned(b,w,y)
    r.done()
    require(rfc.fold(tuple(h for _,h in a))==root,'different old source vector')
    for h in appended:rfc.push_aligned(b,1,h)
    return rfc.fold(tuple(h for _,h in b))


def _code(k,keys):
    if k is None:return b''
    j=bisect_left(keys,k)
    return j if j<len(keys) and keys[j]==k else encoded_key(k)


def _key(code,keys):
    if type(code) is int:
        require(0<=code<len(keys),'unknown source route reference');return keys[code]
    return key_field(code)


def disclosed_terminals(a,keys):
    needed=set()
    for k in keys:
        if k in a.birth:needed.add(k)
        else:needed.add(a.neighbors(k)[0])
    ordered=sorted(needed,key=lambda k:a.birth.get(k,0))
    return [[a.birth.get(k,0),_code(k,keys),_code(a.next[k],keys),*a.state[k]] for k in ordered]


def edits(old,normalized,names,opening):
    values={};nxt={};ids={};past={}
    for i,who,after,plus,h in opening:
        k,high=_key(who,names),_key(after,names)
        require(uint(i) and i<=old.keys and (i==0)==(k is None) and
                (high is None or k is None or k<high) and uint(plus) and plus<=old.size and
                (k is None)==(plus==0) and digest(h) and (plus or h==K0)
                and i not in past and k not in ids,'invalid old terminal')
        past[i]=terminal(k,high,plus,h);values[k]=(plus,h);nxt[k]=high;ids[k]=i
    touched=set(names);new={k for k in names if k not in ids}
    old_names=sorted(k for k in ids if k is not None)
    gaps=defaultdict(list)
    for k in sorted(new):
        j=bisect_left(old_names,k)
        pred=old_names[j-1] if j else None
        require(pred in ids and (nxt[pred] is None or k<nxt[pred]),'no authenticated empty neighbor interval for new route')
        gaps[pred].append(k)
    require(set(ids)==(touched-new)|set(gaps),'incomplete or unused mutable key evidence')
    for prev,inserted in gaps.items():
        upper=nxt[prev]
        for k in inserted:nxt[prev]=k;prev=k
        nxt[prev]=upper
    append=[];order=[]
    for k,p,raw in normalized:
        if k not in values:
            values[k]=(0,K0);order.append(k)
        pos,h=values[k]
        require(pos<=p,'out-of-order original key row')
        append.append(successor(k,p,pos,h));values[k]=(p+1,key_step(pos,h,p,raw))
    require(set(order)==new,'unregistered new key')
    updated={i:terminal(k,nxt[k],*values[k]) for k,i in ids.items()}
    tail=[terminal(k,nxt[k],*values[k]) for k in order]
    return append,past,updated,tail


def advance(source,old,packet):
    tag,e,frame,coords,raw,old_terms,occ_proof,term_proof=caps.decode(packet)
    require(tag==b'SCupdat1' and e==old.epoch+1,'wrong successor transition')
    before,after,rows=source.rows(e,frame)
    require(before.underlying()==(old.epoch,old.size,old.raw,old.chain),'wrong previous native issuance')
    normalized=events(rows,coords,raw)
    names=sorted(k for k,_ in rows)
    require(len(set(names))==len(names),'duplicate normalized source key')
    add,past,changed,tail=edits(old,normalized,names,old_terms)
    occ=transition(old.count,old.occurrences,{},{},add,occ_proof)
    head=transition(old.keys+1,old.heads,past,changed,tail,term_proof)
    return State(e,after.size,after.raw,after.chain,old.count+len(add),old.keys+len(tail),occ,head)


def propose(source,catalogue,a,old,epoch,m,nodes):
    names=sorted(k for k,_ in nodes)
    frame=source.frame_proof(epoch,catalogue,m)
    coords,raw=coordinates(nodes)
    terms=disclosed_terminals(a,names)
    new_count=sum(k not in a.birth for k in names)
    occ=patch(a.occ,(),bool(nodes))
    heads=patch(a.heads,[x[0] for x in terms],bool(new_count))
    packet=caps.encode([b'SCupdat1',epoch,frame,coords,raw,terms,occ,heads])
    return packet,dict(source=len(caps.encode(frame)),coordinates=len(coords),original_hashes=len(raw),opened_terminals=len(terms),
                       terminal_evidence=len(caps.encode(terms)),occurrence_cover=len(occ),terminal_cover=len(heads))
