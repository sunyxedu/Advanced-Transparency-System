"""Combine historical packed-bank or ordered-AVL point proofs for an entire single-head transaction."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256

from external_prefix_caps import encode,decode
from grouped_incidence_neighbor_query import pair
from incidence_directory import Bank,Row,level,highest,stack_hash,top_range,key_id,STACK_EMPTY
from incidence_storage import DiskQuery
from incidence_merkle import BANK,digest,is_hash,opaque,word
import multikey_incidence_birth as birth_codec
from multikey_incidence_merkle import active,read_posts,write_posts,subset
from ordered_catalog_receipt import _encode,_decode,EMPTY as BIRTH_EMPTY
from packed_digit_runs import require
from rank_page_cover import split_size


def birth_cut(root,missing):
    if not missing or root is None:return b""
    stops=set();todo=[root];at=0
    while todo:
        v=todo.pop();h=v.head
        while at<len(missing) and missing[at]<h.lo[0]:at+=1
        if at==len(missing) or missing[at]>h.hi[0]:stops.add(v)
        else:
            require(v.left is not None and v.right is not None,"asked negative name exists")
            todo.extend((v.right,v.left))
    native=_encode([root],stops)
    options=[native,birth_codec.pack(root,stops)]
    if root.head.n<=4*len(missing):options.append(birth_codec.pack(root,stops,full=True))
    return min(options,key=len)


def read_birth(pin,missing,wire):
    if not missing or pin.keys==0:
        require(not wire and (pin.keys>0 or pin.births==BIRTH_EMPTY),"unneeded birth proof")
        return 0
    if wire.startswith(birth_codec.TAG):return birth_codec.read(pin.births,pin.keys,missing,wire)
    [(root,fringe)]=_decode([pin.births],wire)
    require(root.head.n==pin.keys,"incorrect name-registry cardinality")
    at=0
    for v in fringe:
        while at<len(missing) and missing[at]<v.head.lo[0]:at+=1
        require(at==len(missing) or missing[at]>v.head.hi[0],"unresolved possible original registered name")
    return len(fringe)


def locate(db,names):
    """Batched lower bounds in the preexisting sorted raw name table, with no per-key locator oracle."""
    result={}
    def search(a,b,lo,hi):
        if a==b:return
        if lo==hi:
            result.update((k,None) for k in names[a:b]);return
        m=(a+b)//2;k=names[m]
        idx=bisect_left(range(db.d),k,lo,hi,key=db.name)
        found=idx<hi and db.name(idx)==k
        result[k]=idx if found else None
        search(a,m,lo,idx);search(m+1,b,idx+int(found),hi)
    search(0,len(names),0,db.d)
    return result


def bank_write(db,snap,t,qs,*,skip=False,post_options=None):
    names=active(qs);statuses=[None]*len(names)
    locations=defaultdict(dict);lookups={};missing=[]
    addresses=locate(db,names)
    for ix,k in enumerate(names):
        kid=key_id(k);loc=DiskQuery(db,kid,addresses[k])
        found=loc.old_slot(kid,snap.epoch)
        if found is None:missing.append(k);continue
        j,slot=found
        locations[j][slot]=(ix,k);lookups[k]=loc.positions[kid]
    regs=birth_cut(snap.birth_tree,missing)
    rows={};terms={};levels=[];below=b"";visits=side_count=0
    if locations:
        lower=min(locations);upper=highest(snap.pin.incidence,db.mode)
        raw,banks=top_range(snap.top,upper,lower)
        below=raw.digest if raw is not None else STACK_EMPTY
        for j,v in enumerate(banks,lower):
            if j not in locations:levels.append(v.fields());continue
            slots=sorted(locations[j])
            _,opened,sides,c=subset(v.count,slots,split_size,BANK,node=v.root)
            visits+=c;side_count+=len(sides)//32
            levels.append([v.count,sides])
            for s in slots:
                ix,k=locations[j][s];row=opened[s].value
                require(row.key==key_id(k) and level(row.touches,db.mode)==j,"unrelated native location")
                statuses[ix]=[row.touches,row.count,s]
                rows[k]=(row.count,row.post)
    post,answers,used,work=(None,[],[],{}) if skip else write_posts(qs,rows,lookups,t,choices=post_options)
    wire=encode([b"IBmulti1",statuses,regs,below,levels,post])
    return wire,answers,used,dict(**work,directory_forks=visits,bank_boundaries=side_count,spine=len(levels),
                                  missing=len(missing),birth_witness_bytes=len(regs))


def _bank_read(pin,mode,t,qs,wire,bodies,*,post_result=None):
    require(type(t) is int and pin.through<=t<1<<64,"wrong raw cutoff")
    tag,statuses,registry,below,levels,post=decode(wire)
    names=active(qs)
    require(tag==b"IBmulti1" and len(names)==len(statuses),"wrong bank request set")
    slots=defaultdict(dict);properties={}
    for k,status in zip(names,statuses,strict=True):
        if status is None:continue
        g,n,s=status
        require(type(g)is int and type(n)is int and 0<g<=pin.incidence and g<=n<=pin.occurrences
                and type(s)is int and 0<=s<pin.keys,"bad disclosed native row")
        j=level(g,mode)
        require(s not in slots[j],"two original names in a slot")
        slots[j][s]=k;properties[k]=(g,n)
    missing=[k for k in names if k not in properties]
    read_birth(pin,missing,registry)
    roots,answers,used=(read_posts(qs,{k:n for k,(g,n) in properties.items()},t,post,bodies)
                       if post_result is None else post_result)
    require(set(roots)==set(properties),"different named native rows")
    if slots:
        lo=min(slots);hi=highest(pin.incidence,mode)
        require(len(levels)==hi-lo+1 and is_hash(below) and (lo or below==STACK_EMPTY),"bad bank spine")
        chain=below
        for j,v in enumerate(levels,lo):
            if j in slots:
                n,sides=v
                require(type(n)is int and 0<n<=pin.keys,"invalid packed bank population")
                known={s:Row(key_id(k),properties[k][0],properties[k][1],roots[k]).node() for s,k in slots[j].items()}
                root,_,_,_=subset(n,sorted(known),split_size,BANK,known=known,proof=sides)
                bank=Bank(n,root)
            else: bank=Bank.open(v)
            chain=stack_hash(j,bank,chain)
        require(chain==pin.banks,"does not open the original cumulative banks")
    else:require(not levels and below==b"","unnecessary bank state")
    return answers,used


def _selected(root,ask):
    known=set();hit={};nexts=set()
    def go(v,a,b,following):
        if a==b:return
        known.add(v)
        if v.h==1:
            for k in ask[a:b]:
                if k==v.name:hit[k]=v
                elif k>v.name and following is not None:nexts.add(following)
            return
        m=bisect_left(ask,v.name,a,b)
        go(v.left,a,m,v.right)
        go(v.right,m,b,following)
    if root is not None:go(root,0,len(ask),None)
    for v in nexts:
        while v.h>1:
            known.add(v);v=v.left
        known.add(v)
    return known,hit


def grouped_write(db,pin,root,t,qs,*,skip=False,post_options=None):
    names=active(qs);known,found=_selected(root,names)
    indices={k:i for i,k in enumerate(names)};terminal=0
    def tree(v):
        nonlocal terminal
        if v not in known:terminal+=1;return [v.h,v.cached]
        if v.h>1:return [2,tree(v.left),tree(v.right)]
        if v.name in found:return [0,indices[v.name],v.n]
        return [1,v.name,v.n,v.post.digest]
    cut=tree(root) if names and root is not None else None
    ph={k:(v.n,v.post) for k,v in found.items()}
    loc={k:db.for_row(v) for k,v in found.items()}
    post,answers,used,work=(None,[],[],{}) if skip else write_posts(qs,ph,loc,t,choices=post_options)
    return encode([b"IGmulti1",cut,post]),answers,used,dict(**work,directory_forks=sum(v.h>1 for v in known),
                                   directory_boundary=terminal,missing=len(names)-len(found))


def _grouped_read(pin,t,qs,wire,bodies,*,post_result=None):
    require(type(t)is int and pin.through<=t<1<<64,"wrong registered raw size")
    tag,cut,post=decode(wire);names=active(qs);seen={};marks=[]
    require(tag==b"IGmulti1","unrelated ordered proof")
    def count(v):
        require(type(v)is list and len(v)>=2,"invalid native contour")
        if len(v)==2:
            h,d=v
            require(type(h)is int and 0<h<128 and is_hash(d),"bad frontier")
            marks.append(None);return
        if v[0]==2:
            require(len(v)==3,"bad split");count(v[1]);count(v[2]);return
        if v[0]==0:
            _,ix,n=v
            require(type(ix)is int and 0<=ix<len(names) and type(n)is int and 0<n<=pin.occurrences
                    and names[ix] not in seen,"invalid original row")
            k=names[ix];seen[k]=n
        else:
            require(v[0]==1 and len(v)==4,"invalid boundary")
            _,k,n,d=v
            require(type(n)is int and 0<n<=pin.occurrences and is_hash(d),"invalid old row details")
            key_id(k)
        marks.append(k)
    if names and pin.keys:count(cut)
    else:require(cut is None,"unused directory proof")
    roots,answers,used=(read_posts(qs,seen,t,post,bodies) if post_result is None else post_result)
    require(set(roots)==set(seen),"different opened original POST keys")
    if not names or not pin.keys:return answers,used
    def checked(v):
        if len(v)==2:return tuple(v)
        if v[0]==2:return pair(checked(v[1]),checked(v[2]))
        if v[0]==0:
            _,ix,n=v;k=names[ix];d=roots[k].digest
        else:_,k,n,d=v
        return 1,sha256(b"GrpAvRow"+key_id(k)+word(n)+d).digest()
    require(checked(cut)==(pin.height,pin.root),"unrelated historical directory")
    bounds=[(k,i) for i,k in enumerate(marks) if k is not None]
    ordered=[k for k,_ in bounds]
    require(all(a<b for a,b in zip(ordered,ordered[1:])),"bad native order")
    i=0
    for k in names:
        while i<len(ordered) and ordered[i]<k:i+=1
        if k in seen:continue
        require((i==0 and bounds and bounds[0][1]==0 and k<ordered[0]) or
                (i==len(bounds) and bounds and bounds[-1][1]==len(marks)-1 and ordered[-1]<k) or
                (0<i<len(bounds) and ordered[i-1]<k<ordered[i] and bounds[i-1][1]+1==bounds[i][1]),
                "unproven absence in partial sorted directory")
    return answers,used


def bank_read(pin,mode,t,qs,wire,bodies):
    return _bank_read(pin,mode,t,qs,wire,bodies)


def grouped_read(pin,t,qs,wire,bodies):
    return _grouped_read(pin,t,qs,wire,bodies)
