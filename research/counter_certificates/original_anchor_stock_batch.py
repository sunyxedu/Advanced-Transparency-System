"""Check complete keyed batches against real source projections and both original auxiliary checkpoint histories."""

from bisect import bisect_left
from hashlib import sha256
from pathlib import Path
from struct import unpack
from tempfile import TemporaryDirectory

from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from multihead_anchor_forest import Planner
from multihead_repair_receiver import transport
from original_anchor_projection import anchor_digest,optimize
from original_anchor_source import APPROVED_PROJECTION,Row,authorise,open_row
from packed_digit_runs import require
from rank_page_cover import Directory,split_size
from rfc_catalog_query import verify_consistency
from rfc_source_batch import aligned_widths
import shared_manifest_source as carry


def forced(ref):
    if ref.count==1:return [ref.first]
    if ref.count==2:return [ref.first,ref.last]
    if ref.count==ref.last-ref.first+1:return list(range(ref.first,ref.last+1))
    return None


def consistency_terms(known,first,second,old,new,path):
    verify_consistency(first,second,old,new,tuple(path))
    if not first or first==second:return
    lo=0;size=second;remaining=first;shared=True;parents=[]
    while remaining!=size:
        left=split_size(size);inside=remaining<=left
        parents.append((lo,size,left,inside))
        if inside:size=left
        else:
            lo+=left;remaining-=left;size-=left;shared=False
    supplied=iter(path);full=old if shared else next(supplied);prefix=full
    known[lo,size]=full
    for a,n,left,inside in reversed(parents):
        other=next(supplied)
        if inside:
            known[a+left,n-left]=other;full=TreeHash.join(full,other)
        else:
            known[a,left]=other;full=TreeHash.join(other,full);prefix=TreeHash.join(other,prefix)
            known[a,first-a]=prefix
        known[a,n]=full
    require(full==new and prefix==old,'inconsistent original proof coordinates')


def close_source(known):
    """Retain all complete joins obtainable from already authenticated tile/pin proof words."""
    limit=max((a+b for a,b in known),default=0)
    todo=[v for v in known if v[1] and v[1]&(v[1]-1)==0];ragged=set()
    while todo:
        a,n=todo.pop();w=n*2;start=a//w*w
        if start+w>limit or (start,w) in known:continue
        if (start,n) in known and (start+n,n) in known:
            known[start,w]=TreeHash.join(known[start,n],known[start+n,n]);todo.append((start,w))
    for a,n in tuple(known):
        while n and n&(n-1):
            if (a,n) in ragged:break
            ragged.add((a,n));left=split_size(n);a+=left;n-=left
    for a,n in sorted(ragged,key=lambda v:v[1]):
        left=split_size(n);l,r=(a,left),(a+left,n-left)
        if (a,n) not in known and l in known and r in known:known[a,n]=TreeHash.join(known[l],known[r])


def opened_cells(projection,known):
    from carry_group_payload import manifest_cells
    def partition(a,n,h):
        half=n//2
        if half and (a,half) in known and (a+half,half) in known:
            yield from partition(a,half,known[a,half])
            yield from partition(a+half,half,known[a+half,half])
        else:yield a,n,h
    return tuple(cell for a,n,h in manifest_cells(projection) for cell in partition(a,n,h))


def observations(projection,requests,raw_paths):
    keys=set();positions={};known={}
    require(len(requests)==len(raw_paths),'wrong interior pin count')
    for req,path in zip(requests,raw_paths,strict=True):
        epoch,name,n,raw,bi,bg,pin,root,lo,hi,last=req
        require(type(epoch) is int and 0<=epoch<len(projection.binary_views) and type(name) is bytes and
                all(type(v) is int for v in (n,pin,lo,hi)) and 0<=lo<=hi<=pin<=n and type(last) is bool,
                'wrong original request')
        view=projection.binary_views[epoch]
        require((n,raw,bi,bg)==(view.size,view.raw,view.mapping,projection.grouped_views[epoch].root),
                'different held raw, BI or BG2 historical checkpoint')
        consistency_terms(known,pin,n,root,raw,path)
        if pin:known[0,pin]=root
        keys.add(route(name))
    for v in projection.binary_views:
        if v.size:known[0,v.size]=v.raw
    for m in projection.manifests:
        start=m.base
        for width,value in zip(aligned_widths(start,start+m.count),m.roots,strict=True):
            known[start,width]=value
            start+=width
    for k in keys:
        found=[]
        for _,ref in projection.by_key.get(k,()):
            group=forced(ref)
            if group is None:
                found=None;break
            found.extend(group)
        positions[k]=found
    close_source(known)
    return sorted(keys),positions,known


def outputs(positions,requests):
    groups=[]
    for _,name,_,_,_,_,_,_,lo,hi,last in requests:
        p=positions[route(name)]
        a,b=bisect_left(p,lo),bisect_left(p,hi)
        groups.append(p[max(a,b-1) if last else a:b])
    return groups


def enumerate_rows(keys,positions,views):
    rows=[]
    for e,v in enumerate(views):
        for k in keys:
            p=positions[k];hits=tuple(p[:bisect_left(p,v.size)])
            spans=optimize(v.size,hits,anchor_cost=2).anchors
            rows.append((e,v,k.to_bytes(32,'big'),hits,spans))
    return rows


def choose_packet_plan(planner,rows,body_positions,known,*,use_anchors):
    distinct={}
    for i,(_,_,_,_,spans) in enumerate(rows):
        if spans:distinct.setdefault(frozenset(spans),i)
    choices=sorted(distinct.values()) if use_anchors else []
    fixed=set(known)|{(i,1) for i in body_positions}
    best=None
    for mask in range(1<<len(choices)):
        idx=tuple(i for j,i in enumerate(choices) if mask>>j&1)
        for flags in planner.masks(idx):
            plan=planner.candidate(idx,flags)
            if plan is None:continue
            available=fixed.union(plan.words,plan.joins)
            unknown=sum(not all(v in available for v in slots) for _,_,_,_,slots in rows)
            score=(len(plan.words)+unknown,*plan.cost,len(idx),idx,flags)
            if best is None or score<best[0]:best=score,plan,available
    require(best is not None,'no legal joint original opening')
    return best[1],best[2]


def receive(trust,host,notes,requests,wire):
    mode,physical,signed,normalized,overrides,raw_paths,packet=transport(wire)
    has_projection=mode in ('projected','projected-partial')
    require(has_projection or mode in ('source-raw','source-native'),'bad original batch mode')
    with TemporaryDirectory() as temp:
        receipt=Path(temp)/'source';receipt.write_bytes(physical)
        if has_projection:
            held=authorise(trust,APPROVED_PROJECTION,host,receipt,signed,notes)
            n,e=unpack('>QI',held.source_journal[40:52])
            require(trust.parts[2]==2 and 0<e<trust.rules().stride and
                    trust.rules().initial_vm==sha256(b'CPCHAIN0').digest(),'wrong source chain profile')
            src=carry.Carry(trust,n,e,held.source_journal[52:])
            projection=carry.disclose(src,signed,normalized,notes)
            require(projection.binary_views[-1].raw==held.final_raw,'inconsistent original source')
        else:
            projection=carry.verify(trust,receipt,host,signed,normalized,notes)
    keys,positions,known=observations(projection,requests,raw_paths)
    supplied=iter(overrides)
    missing=sum(positions[k] is None for k in keys)
    require(type(overrides) is list and len(overrides)==missing,"incorrect supplied position count")
    for k in keys:
        if positions[k] is None:
            require(mode!='source-raw','unresolved original group positions for bare raw mode')
            values=next(supplied,None)
            require(type(values) is list and all(type(p) is int and 0<=p<projection.binary_views[-1].size for p in values)
                    and values==sorted(set(values)),'wrong original position table')
            positions[k]=values
    grouped=outputs(positions,requests)
    union=sorted({i for group in grouped for i in group})
    raw_bodies=packet[0]
    require(type(raw_bodies) is list and len(raw_bodies)==len(union) and all(type(b) is bytes for b in raw_bodies),
            'missing original output bodies')
    bodies=dict(zip(union,raw_bodies,strict=True))
    if mode=='source-native':
        from carry_group_payload import read as read_native
        opened,_=read_native(projection.by_key,keys,union,{i:TreeHash.leaf(b) for i,b in bodies.items()},packet[1],
                             raw_cells=opened_cells(projection,known))
        require(all(tuple(positions[k])==opened[k] for k in keys),'different native positions')
    else:
        if mode=='projected-partial':
            declarations=packet[-1];packet=packet[:-1]
            by_route=set(keys);rows=[];final_rows=set()
            for index,epoch,k,path in declarations:
                require(type(index) is int and type(epoch) is int and 0<=epoch<len(projection.binary_views)
                        and type(k) is bytes and len(k)==32 and int.from_bytes(k,'big') in by_route,
                        'wrong partial key or date')
                view=projection.binary_views[epoch];p=positions[int.from_bytes(k,'big')]
                hits=tuple(p[:bisect_left(p,view.size)])
                spans=optimize(view.size,hits,anchor_cost=2).anchors
                rows.append((epoch,view,k,hits,spans))
                if epoch==len(projection.binary_views)-1:final_rows.add(int.from_bytes(k,'big'))
            require(by_route==final_rows,'missing terminal position row')
        else:rows=enumerate_rows(keys,positions,projection.binary_views) if has_projection else []
        planner=Planner(union,known,[r[-1] for r in rows])
        chosen,flags,words,covers=packet[1:]
        require(type(chosen) is list and all(type(i) is int for i in chosen) and type(flags) is int
                and type(words) is list and type(covers) is list,'invalid opening selectors')
        plan=planner.candidate(tuple(chosen),flags)
        require(plan is not None,'unsupported original output')
        vals=planner.derive(plan,bodies,known,words)
        opaque=iter(covers);count=0
        if has_projection:
            catalogue=Directory(TreeHash,True)
            for i,(epoch,view,k,pos,spans) in enumerate(rows):
                if all(v in vals for v in spans):
                    h=anchor_digest(view.size,spans,lambda a,b:vals[a,b])
                else:
                    require(i not in plan.lists,'unresolved activated original operand')
                    h=next(opaque,None);count+=1
                rr=Row(epoch,view.size,k,view.raw,pos,spans,h)
                if mode=='projected-partial':
                    ptr,_,_,path=declarations[i];open_row(held,ptr,rr,path)
                else:catalogue.append_leaf(rr.leaf())
            if mode=='projected':
                require(len(rows)==held.count and catalogue.root()==held.catalogue,'different licensed projection catalogue')
        require(count==len(covers),'unused application hashes')
    return [tuple((p,bodies[p]) for p in ps) for ps in grouped]
