"""Grant native ordered controls the same distinct-route and exact-value sharing as the linked archive."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
from struct import pack

from balance_radix import Head
from check_cochange_source import flat_update
from cochange_merkle_map import EMPTY,Ref,Session,node_reference
from joint_binary_map import JointDirectory
from measure_run_source_controls import large_source
from measure_traffic_aware_merkle import inputs
from measure_traffic_linked_directory import OUT
from native_reorder_tape import take
from packed_digit_runs import require
import single_posting_merkle as pat


def width(n):return max(1,(n.bit_length()+7)//8)
def word(v,w):return v.to_bytes(w,'big')


def flat_control(frames,names,area):
    store={};root=EMPTY;roots=[root];attempts=0
    for rows in frames:
        root,op=flat_update(store,root,rows);attempts+=op.creations;roots.append(root)
    live=set();stack=list(roots)
    while stack:
        v=stack.pop()
        if v==EMPTY or v in live:continue
        live.add(v);l,_,_,r=store[v];stack.extend((l,r))
    ordered=sorted(live,key=lambda r:(r.height,r.digest));ids={r:i for i,r in enumerate([EMPTY,*ordered])}
    ki={k:i for i,k in enumerate(names)};w,kw,cw=width(len(ordered)),width(len(names)-1),width(len(names))
    vals=sorted({(store[r][1],store[r][2]) for r in ordered});vi={kh:j for j,kh in enumerate(vals)};vw=width(len(vals)-1)
    sizes={}
    for pooled in (False,True):
        header=b'TAflat01'+pack('>QQQQBBBB',len(names),len(ordered),len(roots),len(vals) if pooled else 0,w,kw,cw,vw)
        b=bytearray(header+b''.join(word(k,32) for k in names))
        if pooled:
            for k,h in vals:b.extend(word(ki[k],kw)+h)
        for r in ordered:
            l,k,h,u=store[r]
            val=word(vi[k,h],vw) if pooled else word(ki[k],kw)+h
            b.extend(r.digest+word(r.height,1)+word(r.count,cw)+word(ids[l],w)+word(ids[u],w)+val)
        for r in roots:b.extend(word(ids[r],w))
        f=area/('flat-pooled.archive' if pooled else 'flat-direct.archive');f.write_bytes(b);r=BytesIO(f.read_bytes())
        require(take(r,len(header))==header,'wrong compact flat header')
        get=lambda n:int.from_bytes(take(r,n),'big')
        ks=[get(32) for _ in names];values=[(ks[get(kw)],take(r,32)) for _ in vals] if pooled else []
        recovered=[EMPTY];cells={}
        for _ in ordered:
            h=take(r,32);height,count=get(1),get(cw);a,b=get(w),get(w)
            require(a<len(recovered) and b<len(recovered),'future reference in original AVL control')
            k,v=values[get(vw)] if pooled else (ks[get(kw)],take(r,32))
            fields=recovered[a],k,v,recovered[b];ref=node_reference(*fields)
            require(ref==Ref(count,height,h),'incorrect old flat native node');recovered.append(ref);cells[ref]=fields
        actual=[recovered[get(w)] for _ in roots]
        require(actual==roots and not r.read(1),'incorrect original historical flat roots');sizes[f.name]=f.stat().st_size
        search=Session(store=cells)
        for e,rows in enumerate(frames,1):
            for k,old,h in rows:
                require(search.find(actual[e-1],k)==old and search.find(actual[e],k)==h,'wrong reloaded old/new AVL lookup')
    return dict(attempted=attempts,memoized=len(store),memoized_blocks=3*len(store),root_nodes=len(ordered),
                orphaned_memo_terms=len(store)-len(ordered),retained=sizes,best_bytes=min(sizes.values()),
                includes_key_dictionary=True,needs_locator=False)


def patricia_control(frames,names,scope,area):
    if scope=='go':
        s=large_source();native=s.ordinary.native
        require(all((v.digest if v else pat.EMPTY)==ref.mapping for v,ref in zip(native,s.views['ordinary'],strict=True)),
                'wrong original native BI snapshots')
    else:
        # Same 32-byte fixture heads; the conventional reference includes source ordinal and occurrence count too.
        tree=JointDirectory();native=[None];freq={}
        for e,rows in enumerate(frames,1):
            changes={}
            for k,_,h in rows:
                freq[k]=freq.get(k,0)+1;changes[k]=Head(e,freq[k],h)
            tree.put_batch(changes);native.append(tree.node)
    leaves={};forks={};seen=set()
    def collect(v):
        if not v or v.digest in seen:return
        seen.add(v.digest)
        if type(v) is pat.Leaf:leaves[v.digest]=v;return
        collect(v.left);collect(v.right);forks[v.digest]=v
    for v in native:collect(v)
    objects=[*leaves.values(),*forks.values()];ids={v.digest:i+1 for i,v in enumerate(objects)}
    ki={k:i for i,k in enumerate(names)};w=width(len(objects));kw=width(len(names)-1)
    maximum=max((v.head.last for v in leaves.values()),default=0);mw=width(maximum)
    result={}
    for inherited in (False,True):
        header=b'TAptri01'+pack('>QQQQBBBB',len(names),len(leaves),len(forks),len(native),w,kw,mw,int(inherited))
        blob=bytearray(header+b''.join(word(k,32) for k in names));digests=[pat.EMPTY if inherited else sha256(b'').digest()]
        for v in leaves.values():
            digest=v.digest if inherited else sha256(b'\0'+word(v.key,32)+v.head.posting).digest()
            meta=(word(v.head.last,mw)+word(v.head.count,mw)) if inherited else b''
            digests.append(digest);blob.extend(digest+word(ki[v.key],kw)+v.head.posting+meta)
        for v in forks.values():
            a,b=ids[v.left.digest],ids[v.right.digest]
            digest=v.digest if inherited else sha256(b'\x03'+bytes([v.bit])+digests[a]+digests[b]).digest()
            digests.append(digest);blob.extend(digest+bytes([v.bit])+word(a,w)+word(b,w))
        for v in native:blob.extend(word(ids[v.digest] if v else 0,w))
        label='original-metadata' if inherited else 'head-only';path=area/('patricia-'+label+'.archive');path.write_bytes(blob)
        r=BytesIO(path.read_bytes());require(take(r,len(header))==header,'incorrect Patricia source dimensions')
        get=lambda n:int.from_bytes(take(r,n),'big');ks=[get(32) for _ in names]
        cells=[None];hashes=[digests[0]]
        for _ in leaves:
            expect=take(r,32);k=ks[get(kw)];h=take(r,32)
            expected=pat.leaf(k,Head(get(mw),get(mw),h)).digest if inherited else sha256(b'\0'+word(k,32)+h).digest()
            require(expected==expect,'incorrect Patricia leaf');cells.append((-1,k,h));hashes.append(expect)
        for _ in forks:
            expect=take(r,32);bit=get(1);a,b=get(w),get(w)
            require(0<a<len(cells) and 0<b<len(cells),'incorrect Patricia child')
            expected=pat.fork_hash(bit,hashes[a],hashes[b]) if inherited else sha256(b'\x03'+bytes([bit])+hashes[a]+hashes[b]).digest()
            require(expected==expect,'incorrect Patricia branch');cells.append((bit,a,b));hashes.append(expect)
        roots=[get(w) for _ in native];require(not r.read(1) and hashes==digests,'different original Patricia archive')
        if inherited:require([hashes[j] for j in roots]==[v.digest if v else pat.EMPTY for v in native],'different original BI root')
        def query(v,k,opening):
            if not v:return None
            while cells[v][0]>=0:
                opening.add(v);bit,a,b=cells[v];v=b if pat.direction(k,bit) else a
            _,occupant,h=cells[v];return h if occupant==k else None
        visits=0
        for e,rows in enumerate(frames,1):
            inner=set()
            for k,old,h in rows:
                require(query(roots[e-1],k,set())==old and query(roots[e],k,inner)==h,'wrong Patricia old/new presence')
            visits+=len(inner)
        require(visits==len(forks),'count of newly reached native forks differs from batch updates')
        result[label]=dict(changed_leaves=sum(map(len,frames)),changed_forks=visits,memoized_blocks=2*(visits+len(leaves)),
                           bytes=path.stat().st_size,positive_and_prior_lookups=2*sum(map(len,frames)),
                           original_root=inherited and scope=='go',root_digest=hashes[roots[-1]].hex())
    return result


def main(case):
    frames,*_=inputs(case);names=sorted({k for rows in frames for k,_,_ in rows})
    area=OUT/case/'ordered-controls';area.mkdir(exist_ok=True,parents=True)
    result=dict(flat=flat_control(frames,names,area),patricia=patricia_control(frames,names,case,area))
    (area/'checked.json').write_text(json.dumps(result,indent=2)+'\n');print(result)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('case',choices=('go','noisy'));main(a.parse_args().case)
